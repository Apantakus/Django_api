import logging
from django.utils.http import urlsafe_base64_decode
from django.utils.encoding import force_str
from django.contrib.auth.tokens import default_token_generator
from django.contrib.auth import get_user_model

User = get_user_model()
logger  = logging.getLogger(__name__)


class TokenVerifier:
    
    """
        Helper class for verification token operations
    """
    
    @staticmethod
    def verify_token(uidb64, token):
        """
        Verify token validity and get associated user
        
        Args:
            uidb4(str) : Base64 encoded user ID
            token(str) :  Verification token
            
        Returns:
            tuple: (is_valid, user or None, error_message)
        """
        
        try:
            #Decode userID
            
            uid = force_str(urlsafe_base64_decode(uidb64)) #this will decode the string
            user = User.objects.get(pk = uid)
            
            #check if token is valid
            
            if default_token_generator.check_token(user, token):
                return True, user, None
            else:
                logger.warning(f"Invalid_token for user : {user.email}")
                return False, None, "Invalid verificaion token"
        except (TypeError, ValueError, OverflowError, User.DoesNotExist) as e:
            logger.error(f"Token verification error : {str(e)}")
            return False, None, "Invalid verification link"
        