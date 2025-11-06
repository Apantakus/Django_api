from rest_framework_simplejwt.tokens import RefreshToken, TokenError
from datetime import datetime, timedelta
from django.conf import settings
from django.core.cache import cache
import jwt
import logging
import uuid
import time
from django.utils import timezone


logger = logging.getLogger(__name__)

class TokenManager:
    """Enhanced JWT Token Manager with security features like token blacklisting and rotation."""
    @staticmethod
    def generate_token(user):
        """Generates secure access and refresh tokens for a user with enhanced screen and security."""
        try:
            refresh = RefreshToken.for_user(user)
            
            #create a unique JTI (JWT ID) identifier for the token for better tracking
            jti = str(uuid.uuid4())
            # Add custom claims with security considerations
            refresh['jti'] = jti
            refresh['username'] = user.username
            refresh['is_staff'] = user.is_staff
            refresh['is_verified'] = user.is_verified
            refresh['email'] = user.email
            refresh['type'] = 'refresh'
            
            #set up different claims for access token
            access_token = refresh.access_token
            access_token_type = 'access'
            access_token['jti'] = str(uuid.uuid4())  #Different JTI for access token
            
            #Get expiration times from settings
            access_expiry = settings.SIMPLE_JWT.get('ACCESS_TOKEN_LIFETIME', timedelta(minutes=15))
            refresh_expiry = settings.SIMPLE_JWT.get('REFRESH_TOKEN_LIFETIME', timedelta(days=14))
            
            #store token metadata in cache for tracking and blacklisting
            TokenManager._store_token_metadata(user.id, jti, 'refresh', 
                                               refresh_expiry.total_seconds())
            
            #return full token
            return {
                'access_token' : str(access_token),
                'refresh_token' : str(refresh),
                'token_type' : 'Bearer',
                'expires_in' : int(access_expiry.total_seconds()),
                'user_id' : user.id,
                'issued_at' : int(time.time())
                
            }
        except Exception as e:
            logger.error(f"Error generating token for user {user.id} : {str(e)}")
            raise e
                    
    @staticmethod
    def refresh_tokens(refresh_token):
        """ Refresh tokens with validation and optional rotation"""
        try:
            #parse and validate the refresh token
            token = RefreshToken(refresh_token)
            
            #check if token is blacklisted
            #jti = token.get('jti')
            user_id = token.payload.get('user_id') 
            jti = token.payload.get('jti')
            if not jti or TokenManager.is_token_blacklisted(user_id, jti):
                logger.warning(f"Attempt to use blacklisted for user {user_id} with JTI {jti}")
                raise TokenError("Token is blacklisted.")    
            #get user from token
            #user_id = token.get('user_id')
            
            from authentication.models import User #import here to avoid circular imports
            try:
                user = User.objects.get(id=user_id)
            except User.DoesNotExist:
                logger.warning(f"User with id {user_id} not found during token refresh.")
                raise TokenError("Invalid token user.")
            #check if user is sill active
            if not user.is_active:
                logger.warning(f"Token refresh attemoted for an inactive user {user_id}.")
                #Blacklist the token
                TokenManager.blacklist_token(jti,)
                raise TokenError("User account is inactive.")
              #if token roation is enabled, blaclist the current token
            if settings.SIMPLE_JWT.get('ROTATE_REFRESH_TOKENS', True):
                TokenManager.blacklist_token(jti)
            #generate a new token for the new refresh token
            return TokenManager.generate_token(user)            
        except TokenError as e:
            logger.warning(f"Token refresh error: {str(e)}")
            raise
        except Exception as e:
            logger.error(f"An expected error during token refresh: {str(e)}")
            raise TokenError(f"Token refresh failed: {str(e)}")
      
    @staticmethod
    def _store_token_metadata(user_id, jti, token_type, expiry_seconds):
                """Store token metadata in cache for tracking and blacklisting."""
                try:
                    #check if we are using Redis or standalone cache
                    if hasattr(cache, 'client'):
                        #Redis implementation
                        user_tokens_key = f"user_tokens_{user_id}"
                        pipe = cache.pipeline()
                        pipe.sadd(user_tokens_key, jti)
                        pipe.expire(user_tokens_key, int(expiry_seconds))
                        pipe.execute()
                    else:
                        #Generic implementation for LocMemCache
                        user_tokens_key = f"user_tokens: {user_id}"
                        token_set = cache.get(user_tokens_key, set())
                        
                        if not isinstance(token_set, set):
                            token_set = set()
                        token_set.add(jti)
                        cache.set(user_tokens_key, token_set, timeout=int(expiry_seconds))
                except Exception as e:
                    logger.error(f" Error storing token metadata : {str(e)}")
    
    @staticmethod
    def is_token_blacklisted(user_id, jti):
        """Check if a token is blacklisted"""
        if not jti:
            return False
        blaclisted_key = f"blacklisted_tokens_{user_id}"
        return cache.get(blaclisted_key)

    @staticmethod
    def blacklist_token(jti):
        """Blacklist a token by its JTI"""
        
        if not jti:
            return False
        #add to blacklist with expirtion time
        blacklist_key = f"blacklisted_tokens_{jti}"
        cache.set(blacklist_key, True, timeout=settings.SIMPLE_JWT.get('BLACKLIST_TIMEOUT', 86400))  #Indefinite blacklisting
      
    @staticmethod
    def validate_token(token_string):
        """Valudate token without using the database
        Returns tuple (is_valid, user_id, token_type)
        """   
        
        try: 
            #first use PyJWT to decode and validate the token without verification
            #to get the algorithm
            
            unverified = jwt.decode(token_string, options={"verify_signature": False})
            alg = unverified.get('alg', settings.SIMPLE_JWT.get('ALGORITHM', 'HS256'))
            
            # Now properly decode and verify the token
            decoded = jwt.decode(
                token_string,
                settings.SIMPLE_JWT. get('SIGNING_KEY', settings.SECRET_KEY),
                algorithms=[alg],
                options={"verify_signature": True,}
                )
            #check token type
            token_type = decoded.get('token_type', decoded.get('type', 'access'))
            user_id = decoded.get('user_id')
            jti = decoded.get('jti')
            
            #check if token is blacklisted
            if jti and TokenManager.is_token_blacklisted(user_id, jti):
                logger.warning(f"Attempt to use blacklisted token with JTI {jti}")
                return (False, None, None)
            
            #check expiration
            exp = decoded.get('exp', 0)
            if exp < int(time.time()):
                logger.debug(f"Token at {datetime.fromtimestamp(exp).isoformat()}")
                return (False, None, None)
            
            return (True, user_id, token_type)
        except jwt.PyJWTError as e:
            logger.debug(f"Token validation error: {str(e)}")
            return (False, None, None)
                    
    @staticmethod
    def blacklist_all_user_tokens(user_id):
        """Blacklist all tokens for a specific user."""
        try:
            user_tokens_key = f"user_tokens: {user_id}"
            if hasattr(cache, 'client'):
                #Redis implementation
                active_tokens = cache.client.smembers(user_tokens_key)
                if not active_tokens:
                    return 0
                #Add each token to blacklist
                for jti in active_tokens:
                    TokenManager.blacklist_token(jti.decode('utf-8') if isinstance(jti, bytes) else jti)
                
                #clear the cache of active tokens
                cache.delete(user_tokens_key)
                return len(active_tokens)
            else:
                #Generic implementation for LocMemCache
                token_set = cache.get(user_tokens_key, set())
                if not token_set:
                    return 0
                #blacklist each token
                for jti in token_set:
                    TokenManager.blacklist_token(jti)
                #clear the cache of active tokens
                cache.delete(user_tokens_key)
                return len(token_set)
           
        except Exception as e:
            logger.error(f"Error blacklisting all tokens for user {user_id} : {str(e)}")
            return 0    
        