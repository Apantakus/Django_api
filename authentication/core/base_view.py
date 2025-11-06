import traceback #to get the traceback of exceptions
import logging #to be able to log errors
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.exceptions import AuthenticationFailed
from rest_framework_simplejwt.exceptions import InvalidToken, TokenError

from authentication.core.response import standardized_response



logger = logging.getLogger(__name__)
class BaseAPIView(APIView):
    """Base class for all common API views with common error handling, logging, and response formatting."""
    
    def handle_exception(self, exc):
        """Standardized exception handling for all API views."""
        if isinstance(exc, AuthenticationFailed):
            return Response(
                standardized_response(success=False, error = str(exc)),
                status=status.HTTP_401_UNAUTHORIZED
            )
        elif isinstance(exc, (InvalidToken, TokenError)):
            return Response(
                standardized_response(success=False, error = "Invalid or expired token."),
                status=status.HTTP_401_UNAUTHORIZED
            )
            
        # Log unexpected errors
        logger.error(f"Unexpected error: {str(exc)}") # Log the error message
        logger.error(traceback.format_exc()) # Log the full traceback for debugging