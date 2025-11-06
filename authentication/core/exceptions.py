from django.utils.translation import gettext_lazy as _
from rest_framework.exceptions import APIException


class AccountLockedException(APIException):
    status_code = 403  # HTTP Status Code for Locked
    default_detail = _("The user account is temporarily locked due to multiple failed attempts.")
    default_code = "account_locked"
    
    
class EmailNotVerifiedException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("Email address has not been verified.")
    default_code = "email_not_verified"
    

class InvalidTokenException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("The provided token is invalid or has expired.")
    default_code = "invalid_token"
    
    
class RateLimitExceededException(APIException):
    status_code = 429  # HTTP Status Code for Too Many Requests
    default_detail = _("Rate limit exceeded. Please try again later.")
    default_code = "rate_limit_exceeded"
    
class PasswordResetTokenExpiredException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("The password reset token has expired.")
    default_code = "password_reset_token_expired"

class UserNotFoundException(APIException):
    status_code = 404  # HTTP Status Code for Not Found
    default_detail = _("The requested user does not exist.")
    default_code = "user_not_found"

class PermissionDeniedException(APIException):
    status_code = 403  # HTTP Status Code for Forbidden
    default_detail = _("You do not have permission to perform this action.")
    default_code = "permission_denied"

class TwoFactorAuthenticationRequiredException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("Two-factor authentication is required to access this resource.")
    default_code = "two_factor_authentication_required"
class SessionExpiredException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("The user session has expired. Please log in again.")
    default_code = "session_expired"
class InvalidCredentialsException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("The provided credentials are invalid.")
    default_code = "invalid_credentials"
class AccountInactiveException(APIException):
    status_code = 403  # HTTP Status Code for Forbidden
    default_detail = _("The user account is inactive.")
    default_code = "account_inactive"
class TokenBlacklistedException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("The token has been blacklisted.")
    default_code = "token_blacklisted"
class OAuthProviderException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("An error occurred with the OAuth provider.")
    default_code = "oauth_provider_error"
class MissingTokenException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("Authentication token is missing.")
    default_code = "missing_token"
class Invalid2FACodeException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("The provided two-factor authentication code is invalid.")
    default_code = "invalid_2fa_code"
class AccountAlreadyExistsException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("An account with the provided details already exists.")
    default_code = "account_already_exists"
class PasswordTooWeakException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("The provided password is too weak.")
    default_code = "password_too_weak"
class UsernameTakenException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("The username is already taken.")
    default_code = "username_taken"
class EmailTakenException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("The email address is already in use.")
    default_code = "email_taken"
class InvalidCaptchaException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("The provided CAPTCHA is invalid.")
    default_code = "invalid_captcha"
class SocialAccountNotLinkedException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("The social account is not linked to any user account.")
    default_code = "social_account_not_linked"
class MFASetupRequiredException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("Multi-factor authentication setup is required.")
    default_code = "mfa_setup_required"
class InvalidSessionException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("The user session is invalid.")
    default_code = "invalid_session"
class AccountDeletionRestrictedException(APIException):
    status_code = 403  # HTTP Status Code for Forbidden
    default_detail = _("Account deletion is restricted for this user.")
    default_code = "account_deletion_restricted"
class EmailChangeNotAllowedException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("Email change is not allowed for this account.")
    default_code = "email_change_not_allowed"
class InvalidOAuthTokenException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("The provided OAuth token is invalid.")
    default_code = "invalid_oauth_token"
class AccountSuspendedException(APIException):
    status_code = 403  # HTTP Status Code for Forbidden
    default_detail = _("The user account has been suspended.")
    default_code = "account_suspended"
class PasswordReuseException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("Reusing previous passwords is not allowed.")
    default_code = "password_reuse_not_allowed"
class InvalidVerificationCodeException(APIException):
    status_code = 400  # HTTP Status Code for Bad Request
    default_detail = _("The provided verification code is invalid.")
    default_code = "invalid_verification_code"
class SessionHijackDetectedException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("Potential session hijacking detected.")
    default_code = "session_hijack_detected"
class AccountNotActivatedException(APIException):
    status_code = 403  # HTTP Status Code for Forbidden
    default_detail = _("The user account has not been activated.")
    default_code = "account_not_activated"
class InvalidRefreshTokenException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("The provided refresh token is invalid or has expired.")
    default_code = "invalid_refresh_token"
class MFARequiredException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("Multi-factor authentication is required to access this resource.")
    default_code = "mfa_required"
    
class AccountDeletionPendingException(APIException):
    status_code = 403  # HTTP Status Code for Forbidden
    default_detail = _("The user account deletion is pending and cannot be accessed.")
    default_code = "account_deletion_pending"
class InvalidLoginAttemptException(APIException):
    status_code = 401  # HTTP Status Code for Unauthorized
    default_detail = _("Invalid login attempt detected.")
    default_code = "invalid_login_attempt"