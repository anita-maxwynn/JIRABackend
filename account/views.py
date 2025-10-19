from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated
from rest_framework_simplejwt.tokens import RefreshToken
from django.conf import settings
from django.contrib.auth import get_user_model
from .serializers import RegisterSerializer, LoginSerializer, UserSerializer
import requests  # Standard HTTP client

User = get_user_model()


class CurrentUserView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        serializer = UserSerializer(request.user)
        return Response({"data": serializer.data})


class SignUpView(APIView):
    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            refresh = RefreshToken.for_user(user)
            return Response({
                "refresh": str(refresh),
                "access": str(refresh.access_token),
                "user": UserSerializer(user).data,
            })
        return Response(serializer.errors, status=400)


class LoginView(APIView):
    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.validated_data["user"]
            refresh = RefreshToken.for_user(user)
            return Response({
                "refresh": str(refresh),
                "access": str(refresh.access_token),
                "user": UserSerializer(user).data,
            })
        return Response(serializer.errors, status=400)


class SocialLoginView(APIView):
    def post(self, request):
        provider = request.data.get("provider")
        token = request.data.get("token")
        code = request.data.get("code")

        if provider not in settings.SOCIAL_PROVIDERS:
            return Response({"error": "Unsupported provider"}, status=400)

        conf = settings.SOCIAL_PROVIDERS[provider]
        access_token = token

        # GitHub: exchange code for access_token
        if provider == "github" and code:
            token_resp = requests.post(
                conf["token_url"],
                headers={"Accept": "application/json"},
                data={
                    "client_id": conf["client_id"],
                    "client_secret": conf["client_secret"],
                    "code": code,
                },
            )
            token_data = token_resp.json()
            access_token = token_data.get("access_token")

        # Fetch user info
        headers = {"Authorization": f"Bearer {access_token}"}
        userinfo_resp = requests.get(conf["userinfo_url"], headers=headers)
        if userinfo_resp.status_code != 200:
            return Response({"error": "Invalid access token"}, status=400)
        data = userinfo_resp.json()

        # Parse user info
        if provider == "google":
            email = data.get("email")
            username = data.get("sub")
        elif provider == "github":
            email = data.get("email")
            if not email:
                emails_resp = requests.get(conf["email_url"], headers=headers)
                emails = emails_resp.json()
                email = next((e["email"] for e in emails if e.get("primary")), None)
            username = str(data.get("id"))

        if not email:
            return Response({"error": "Email not available"}, status=400)

        # Create or get user
        user, created = User.objects.get_or_create(
            email=email, defaults={"username": username}
        )

        # Issue JWT
        refresh = RefreshToken.for_user(user)
        return Response({
            "refresh": str(refresh),
            "access": str(refresh.access_token),
            "created": created,
            "email": email,
            "provider": provider,
        })
