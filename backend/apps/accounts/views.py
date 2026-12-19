"""Session authentication endpoints for the SPA (AGENTS.md §3.4, §8.4)."""

from django.contrib.auth import authenticate, login, logout
from django.middleware.csrf import get_token, rotate_token
from rest_framework import status
from rest_framework.authentication import CSRFCheck, SessionAuthentication
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .serializers import LoginSerializer, UserSerializer


def enforce_csrf(request) -> None:
    """Require a valid CSRF token even on anonymous unsafe requests (login)."""
    django_request = getattr(request, "_request", request)

    def dummy_get_response(_request):
        return None

    check = CSRFCheck(dummy_get_response)
    check.process_request(django_request)
    reason = check.process_view(django_request, None, (), {})
    if reason:
        raise PermissionDenied(f"CSRF Failed: {reason}")


class SessionView(APIView):
    """Return the current session user and ensure the CSRF cookie is set."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [AllowAny]

    def get(self, request):
        get_token(request._request)
        user = request.user
        authenticated = bool(
            user and user.is_authenticated and getattr(user, "is_active", True)
        )
        return Response(
            {
                "authenticated": authenticated,
                "user": UserSerializer(user).data if authenticated else None,
            }
        )


class LoginView(APIView):
    """Authenticate via Django session and rotate the session/CSRF secrets."""

    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        enforce_csrf(request)
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = authenticate(
            request=request._request,
            username=serializer.validated_data["username"],
            password=serializer.validated_data["password"],
        )
        if user is None:
            return Response(
                {"detail": "Invalid username or password."},
                status=status.HTTP_401_UNAUTHORIZED,
            )
        login(request._request, user)
        rotate_token(request._request)
        get_token(request._request)
        return Response(
            {"authenticated": True, "user": UserSerializer(user).data}
        )


class LogoutView(APIView):
    """Flush the session and rotate the CSRF token."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated]

    def post(self, request):
        logout(request._request)
        rotate_token(request._request)
        get_token(request._request)
        return Response(status=status.HTTP_204_NO_CONTENT)
