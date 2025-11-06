import logging
import traceback
from django.utils import timezone
from django.conf import settings
from django.core.cache import cache
from django.contrib.auth import authenticate
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError

from authentication.serializers import UserSerializer
from authentication.core.jwt_utils import TokenManager
from authentication.models import User
from rest_framework_simplejwt.tokens import RefreshToken

logger = logging.getLogger(__name__)


class AuthenticationService:
    """Service class to handle authentication-related business logic"""
    
    
    @staticmethod
    def register(email, password, phone_number= None, full_name = None, request_meta=None):
        """Handle user registration with email and password
        
        Args:
            email (str): User email
            password (str): User password
            phone_number (str, optional) : User's phone number
            full_name (str, optional) : User's full name
            request_meta (dict, optional) : Request metadata for security logging
        
        Returns:
            tuple: (success, response_dict, status_code)
        """
        
        from authentication.verification.services import EmailVerificationService
        #first checking if user has provided email or password
        if not email or not password:
            return False, {"success":False, "error":"Email and password are required"}
        
        #log registration attempt
        
        if request_meta:
            logger.info(f"Registration attempt from IP: {request_meta.get('REMOTE_ADDR')}")
            
        #if user provides email and password,
        try:
            #checking to see if email already exists in the database
            if User.objects.filter(email=email).exists():
                return False, {"success": False, "error": "A user with this email already exists"}, 400
            
            #validate the password strength
            try:
                validate_password(password)
            except ValidationError as e:
                return False, {"success": False, "error": ", ".join(e.messages)}, 400
            
            # ✅ Generate a unique username
            from django.utils.text import slugify
            base_username = slugify(full_name) if full_name else email.split("@")[0]
            username = base_username
            counter = 1
            while User.objects.filter(username=username).exists():
                username = f"{base_username}{counter}"
                counter += 1
            
            #if both email and password are good, then we will create a new user
            user = User.objects.create_user(
                email = email,
                password = password,
                username=username,
                is_verified = False #Email verification needed
            )
            
            
            #Update additional fields if provided
            if full_name:
                user.full_name = full_name
                user.save(update_fields = ['full_name'])
                
            if phone_number:
                user. phone_number = phone_number
                user.save(update_fields = ['phone_number'])
                
            #Queue Verification email for new users asynchronously
            
            if user.email and settings.REQUIRE_EMAIL_VERIFICATION:
                #Use cache to mark that verification email should be sent
                
                cache_key = f"queue_verification_email_{user.id}"
                cache.set(cache_key, True, timeout=3600) #1hr queue validity
                
                #trigger an asynchronous task for email sending 
                
                try: 
                    #Forward to EmailVerificationService for sending email
                    EmailVerificationService.send_verification_email_background(user.id)
                    logger.info(f"Verification email queued for user {user.email}")
                    
                except Exception as thread_error:
                    #Log the error but do not fail registration if the email queuing failed.
                    logger.error(f"Failed to queue verification email for user {user.email}: {str(thread_error)}")
                
            #serialize the user data for response
            serializer = UserSerializer(user)
            
            #generate JWT tokens for the new user
            tokens = TokenManager.generate_token(user)
            
            #log successful registration
            logger.info(f"User registered successfully: {user.email}")
            
            #return success response with user data and tokens
            return True, {"success": True, 
                          "data": serializer.data,
                          "tokens": tokens,
                          "is_new_user": True,
                          "email_verified": user.is_verified,
                          "message": "User registered successfully. Please verify your email.",}, 201
        except Exception as e:
            logger.error(f"Error during user registration: {str(e)}")
            logger.error(traceback.format_exc())
            return False, {"success":False, "error":"Registration failed. Please try again later."}, 500
                    
                    
    @staticmethod
    def login(email, password, device_info = None, request_meta=None):
        
        """
        Handle user login with email and password
        
        Args:
        email (str) : User email
        password (str) : User password
        device_info (dict, optional) : Device information for audit
        request_meta (dict, optional) : Request metadata for security logging
        
        Returns:
                tuple:(success, response_dict, status_code)
        """
        
        
        if not email or not password:
            return False, {
                "success":False,
                "error": "Email and password are required"
            }, 400
            
            
        #Log login attempts with security metadata
        if request_meta:
            logger.info(f"Login attempt from IP : {request_meta.get('REMOTE_ADDR')} User-Agent : {request_meta.get('HTTP_USER_AGENT')}")
            
            
        try:
            #check for accoount lockout
            if cache.get(f"account_lockout:{email}"):
                logger.warning(f"Login attempt for locked account: {email}")
                return False, {
                "success":False,
                "error": "Account temporarily locked due to multiple failed attempt. Try again later",
                "lockout": True
            }, 403
                
                
            #authenticated with django system
            user = authenticate(username = email, password=password)
            
            #if authentication failed
            
            if not user:
                #increment failed login attempts
                failed_attempts = cache.get(f"failed logins:{email}", 0), + 1
                cache.set(f"failed_logins:{email}", failed_attempts, timeout=1800)
                
                #Lock account after 5 failed attempts
                
                if failed_attempts >= 5:
                    cache.set(f"account_lockout:{email}", True, timeout=900)
                    logger.warning(f"Account locked due to failed attempts:{email}")
                    return False, {
                            "success":False,
                            "error": "Account temporarily locked due to multiple failed attempts. Try again later",
                            "lockout": True,
                    }, 403

                logger.warning(f"Failed login attempt for email: {email}")
                return False, {
                            "success":False,
                            "error": "Inavalid email or password",
                    }, 401
            
            if not user.is_active:
                logger.warning(f"Login attempt for disabledaccount: {email}")
                return False, {
                            "success":False,
                            "error": "Account is disabled. Please contact support",
                    }, 403
                
            
            #reset failed login attempts upon successful login
            cache.delete(f"failed_logins:{email}")
            
            #serialize user data
            serializer = UserSerializer(user)
            
            #Generate tokens
            tokens = TokenManager.generate_token(user)
            
            #Record login with device information for audit trail
            
            user.last_login = timezone.now()
            user.save(update_fields=['last_login'])
            
            
            #log successful login
            if request_meta:
                logger.info(f"Login successful for user : {user.email} from IP {request_meta.get('REMOTE_ADDR')}")
                
                #return successful login
                return True, {
                    "data":{
                        'user': serializer.data,
                        'tokens': tokens,
                        'email_verified': user.is_verified,
                        'verification_needed' : not user.is_verified and settings.REQUIRE_EMAIL_VERIFICATION,
                        },
                    }, 200
                
        except Exception as e:
            logger.error(f"Login error: {str(e)}")
            return False, {
                            "success":False,
                            "error": "Authentication failed. Please Try again",
                            "lockout": True,
                    }, 401
                      

    @staticmethod
    def refresh_token(refresh_token):
        """
        Refresh an authentication token
        Args:
            refresh_token(str): The refresh token to use
            
        Returns:
            tuple: (success, response_dict, status_code)
        """
        
        if not refresh_token:
             return False, {
                "success":False,
                "error": "Refresh token is required"
            }, 400
        
        
        #if there is token, use token manager to refresh the tokens
        try:
            tokens = TokenManager.refresh_tokens(refresh_token)
            
            #if it's successful, return successful response data
            
            return True, {
                "success":True,
                "data": {
                    "access_token": tokens['access_token'],
                    "refresh_token":tokens["refresh_token"],
                    "token_type":tokens["token_type"],
                    'expires_in': tokens['expires_in'],
                    },
            }, 200      
            
            
        except   Exception as e:
            logger.error(f"Token refresh error: {str(e)}")
            return False, {
                "success":False,
                "error": "An error occured during token refresh"
            }, 500
              

    @staticmethod
    def validate_token(token, user):
        """
        Validate token and check if it belongs to the user
        Args:
            token(str): The token to validate
            user: The user object to check against
            
        Returns:
            tuple: (success, response_dict, status_code)
        """     
        
        is_valid, user_id, token_type = TokenManager.validate_token(token)
        
        if not is_valid or int(user_id) != user.id:
            logger.warning(f"Token validation failed: expected user {user.id}, got {user_id}")
            return False, {
                            "success":False,
                            "error": "Token validation failed",
                    },401
            
            
        #Access verification status through the service layer with cache handling
        from authentication.verification.services import EmailVerificationService
        success, verification_response, _ = EmailVerificationService.check_verification_status(user)
        
        if not success:
            logger.error(f"Error checking verification status for use {user.id}")
            
            #fallback to provided user object
            is_verified = user.is_verified
        else:
            is_verified = verification_response.get('data', {}).get('is_verified', user.is_verified)
            logger.info(f"Token validation retrieved verification status for user {user.id} : is_verified={is_verified}")
            
        return True, {
                            "success":True,
                            "data": {
                                'valid':True,
                                 'user_id':user.id,
                                 'email_verified':is_verified,
                                },
                    }, 200
                
        
    @staticmethod
    def logout(user, refresh_token = None):
        """
            Handle user logout, invalidating tokens as needed
            
            Args:
                user: The user object logging out
                refresh_token(str, optional): The refresh token to invalidate
                
            Returns:
                tuple: (success, response_dict, status_code)
        """
        
        #invalidate specific token if provided
        
        if refresh_token:
           try:
               token = RefreshToken(refresh_token)
               jti = token.get('jti')
               if jti:
                    TokenManager.blacklist_token(jti)
                    logger.info(f"token blacklisted during logout : {jti}")
                    
           except Exception as e:
               logger.warning(f"Error blacklisting token during logout: {str(e)}")
               
        #log the logout event
        logger.info(f"User logged out : {user.id}")
        
        return True, {
            "success":True,
            "message": "User successfully logged out"
        }, 200
            
                