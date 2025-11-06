import logging
import traceback
import time 
import random
import string

from django.conf import settings
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.utils.http import urlsafe_base64_encode
from  django.utils.encoding import force_bytes
from django.contrib.auth.tokens import default_token_generator
from django.contrib.auth import get_user_model

User = get_user_model()
logger = logging.getLogger(__name__)


class EmailService:
    """Service for sending user verification Email """
    
    
    @staticmethod
    def send_verification_email(user):
        """Send verification email to user with both link and code
        Args:
            user: user object
            Returns:
                    bool : Success status
        """
        
        try:
            #Generate verification token for link
            uid = urlsafe_base64_encode(force_bytes(user.pk))
            token = default_token_generator.make_token(user)
            
            #create verification link
            verify_url = f"{settings.FRONTEND_URL}/auth/email-verify?uid={uid}&token={token}"
            
            #compose email
            subject = f"{settings.APP_NAME} - Verify your email address"
            
            #Template  context
            
            context = {
                'user': user,
                'verify_url': verify_url,
                'app_name': settings.APP_NAME,
                'code_expiry' : '1hr'
            }
            
            try:
                #HTML message
                html_message  = render_to_string('emails/verify_email.html', context)
                
                #pliin text fallback - create a simple text version
                plain_message = f"""
                Hello {user.email}, please verify your email address by clicking the link below:
                
                {verify_url}
                
                Thank you,
                {settings.APP_NAME} Team
                """
            except Exception as template_error:
                #Fallback to plain text email if template rendering fails
                logger.error(f"Template rendering error : {str(template_error)}")
                html_message = None
                plain_message = f"""
                Hello {user.email}, please verify your email address by clicking the link below:
                
                {verify_url}
                
                Thank you,
                {settings.APP_NAME} Team
                
                """
            #verify SMTP service before sending
            try:
                #check if EMAIL_HOST_USER and EMAIL_HOST_PASSWORD are set
                
                if not settings.EMAIL_HOST_USER or not settings.EMAIL_HOST_PASSWORD:
                    logger.error(f"Email credentials not properly configured in settings")
                    return False
                
                from_email = settings.DEFAULT_FROM_EMAIL or settings.EMAIL_HOST_USER
                send_mail(
                    subject=subject,
                    message=plain_message,
                    from_email=from_email,
                    recipient_list=[user.email], 
                    html_message=html_message,
                    fail_silently=False
                )
                logger.info(f"Verification email sent to {user.email}")
                return True
            except Exception as send_error:
                logger.error(f"SMTP error sending verification email: {str(send_error)}")
                logger.error(traceback.format_exc())
                return False
        except Exception as e:
            logger.error(f"Error in verification preparation: {str(e)}")
            logger.error(traceback.format_exc())
            return False
                
            
            
    
    @staticmethod
    def send_verifcation_email_with_retry (user_id, max_attempts = 3):
        try:
            #Get user by ID
            try:
                user = User.objects.get(id=user_id)
            except User.DoesNotExist:
                logger.error(f"Background verification email: User {user_id} not found")
                return
            #check if already verified
            if user.is_verified:
                logger.info(f"Background verification : User {user.email} already verified")
                return
            
            #if not verified, make multiple attempts with backoff
            
            for attempts in range(1, max_attempts + 1):
                
                try: 
                    success = EmailService.send_verification_email(user)
                    if success:
                        logger.info(f"Background verification email sent to  user: {user.email} on attempt {attempts}")
                        return
                    else:
                        logger.error(f"Background verification email failed for user: {user.email} on attempt {attempts}")
                except Exception as e:
                    logger.error(f"Error sending verification email to user {user.email} on attempt {attempts}: {str(e)}")
                    raise Exception("Email sending failed")
                
                #Exponential backoff before next attempt
                if attempts < max_attempts:
                    time.sleep(2 ** attempts)
                    
            logger.error(f"All attempts to send verification email to user {user.email} failed after {max_attempts} attempts.")
        except Exception as e:
            logger.error(f"Unexpected error in send_verification_email_with_retry for user ID {user_id} : {str(e)}")
            logger.error(traceback.format_exc())
                
        
        
    @staticmethod
    def send_password_reset_email(user):
        """Send password reset email to user with link
        Args:
            user: user object
            
        Returns:
            tuple : (bool, reset_code) -success status
            
        """
                
        try:
            #Generate verification token for link
            uid = urlsafe_base64_encode(force_bytes(user.pk))
            token = default_token_generator.make_token(user)
            
            #create verification link
            reset_url = f"{settings.FRONTEND_URL}/auth/password-reset-confirm?uid={uid}&token={token}"
            
            #compose email
            subject = f"{settings.APP_NAME} - Reset your password"
            
            #Template  context
            
            context = {
                'user': user,
                'reset_url': reset_url,
                'app_name': settings.APP_NAME,
                'code_expiry' : '1hr'
            }
            
            try:
                #HTML message
                html_message  = render_to_string('emails/password_reset.html', context)
                
                #pliin text fallback - create a simple text version
                plain_message = f"""
                Hello {user.email}, 
                
                You requested to reset your password for your {settings.APP_NAME}, 
                please reset your password by clicking the link below:
                
                {reset_url}
                
                If you didn't request this, please ignore this email
                
                Thank you,
                {settings.APP_NAME} Team
                """
            except Exception as template_error:
                #Fallback to plain text email if template rendering fails
                logger.error(f"Template rendering error : {str(template_error)}")
                html_message = None
                plain_message = f"""
                Hello {user.email}, 
                
                You requested to reset your password for your {settings.APP_NAME}, 
                please reset your password by clicking the link below:
                
                
                {reset_url}
                
                If you didn't request this, please ignore this email
                
                Thank you,
                {settings.APP_NAME} Team
                
                """
            #verify SMTP service before sending
            try:
                #check if EMAIL_HOST_USER and EMAIL_HOST_PASSWORD are set
                
                if not settings.EMAIL_HOST_USER or not settings.EMAIL_HOST_PASSWORD:
                    logger.error(f"Email credentials not properly configured in settings.")
                    return False
                
                from_email = settings.DEFAULT_FROM_EMAIL or settings.EMAIL_HOST_USER
                send_mail(
                    subject=subject,
                    message=plain_message,
                    from_email=from_email,
                    recipient_list=[user.email], 
                    html_message=html_message,
                    fail_silently=False
                )
                logger.info(f"Password reset email sent to {user.email}")
                return True
            except Exception as send_error:
                logger.error(f"SMTP error sending password reset email: {str(send_error)}")
                logger.error(traceback.format_exc())
                return False
        except Exception as e:
            logger.error(f"Error sending password reset email: {str(e)}")
            logger.error(traceback.format_exc())
            return False
        
        
        
        
        
        