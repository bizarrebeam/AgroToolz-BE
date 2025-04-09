from django.shortcuts import render
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect, csrf_exempt
from django.views.decorators.debug import sensitive_post_parameters

from rest_framework import status, permissions, generics, throttling
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken, BlacklistedToken

from .models import User
from .serializers import UserSerializer, RegisterSerializer, LoginSerializer
from .permissions import IsAdmin
import bleach

# Rate limiting untuk mencegah brute force dan scraping
class LoginRateThrottle(throttling.AnonRateThrottle):
    rate = '5/minute'  # 5 attempts per minute

class RegisterRateThrottle(throttling.AnonRateThrottle):
    rate = '3/minute'  # 3 attempts per minute

class UserListRateThrottle(throttling.UserRateThrottle):
    rate = '20/minute'  # 20 requests per minute for authenticated users

# User registration - Disable CSRF for API endpoint
@method_decorator(csrf_exempt, name='dispatch')
class RegisterAPIView(generics.CreateAPIView):
    serializer_class = RegisterSerializer
    permission_classes = [permissions.AllowAny]
    throttle_classes = [RegisterRateThrottle]
    
    def perform_create(self, serializer):
        # Sanitasi input untuk mencegah XSS
        name = bleach.clean(serializer.validated_data.get('name', ''))
        email = bleach.clean(serializer.validated_data.get('email', ''))
        
        # Update data yang disanitasi
        serializer.validated_data['name'] = name
        serializer.validated_data['email'] = email
        
        serializer.save()

# User login - Disable CSRF for API endpoint 
@method_decorator(csrf_exempt, name='dispatch')
@method_decorator(sensitive_post_parameters('password'), name='dispatch')
class LoginAPIView(APIView):
    permission_classes = [permissions.AllowAny]
    throttle_classes = [LoginRateThrottle]
    
    def post(self, request):
        # Pass request ke serializer context untuk access locking check
        serializer = LoginSerializer(data=request.data, context={'request': request})
        serializer.is_valid(raise_exception=True)
        
        try:
            user = serializer.validated_data['user']
            refresh = RefreshToken.for_user(user)
            
            # Blacklist token lama jika ada
            if hasattr(request, 'auth') and request.auth:
                try:
                    # Blacklist current token
                    token = OutstandingToken.objects.get(token=request.auth)
                    BlacklistedToken.objects.get_or_create(token=token)
                except Exception:
                    pass
            
            return Response({
                'user': UserSerializer(user).data,
                'refresh': str(refresh),
                'access': str(refresh.access_token),
            })
        except Exception as e:
            return Response(
                {'detail': 'Invalid credentials provided.'}, 
                status=status.HTTP_401_UNAUTHORIZED
            )

# User details - CSRF protection required
@method_decorator(csrf_protect, name='dispatch')
class UserDetailAPIView(APIView):
    throttle_classes = [UserListRateThrottle]
    
    def get(self, request):
        serializer = UserSerializer(request.user)
        return Response(serializer.data)

# Logout - CSRF protection required
@method_decorator(csrf_protect, name='dispatch')
class LogoutAPIView(APIView):
    def post(self, request):
        try:
            refresh_token = request.data.get('refresh')
            if refresh_token:
                token = RefreshToken(refresh_token)
                token.blacklist()
                
            # Blacklist access token jika ada
            if hasattr(request, 'auth') and request.auth:
                try:
                    # Blacklist current token
                    token = OutstandingToken.objects.filter(token=request.auth).first()
                    if token:
                        BlacklistedToken.objects.get_or_create(token=token)
                except Exception:
                    pass
                
            return Response({'message': 'Successfully logged out.'}, 
                          status=status.HTTP_200_OK)
        except Exception as e:
            return Response({'error': str(e)}, status=status.HTTP_400_BAD_REQUEST)

# User list - Admin only, CSRF protection required
@method_decorator(csrf_protect, name='dispatch')
class UserListAPIView(generics.ListAPIView):
    queryset = User.objects.all()
    serializer_class = UserSerializer
    permission_classes = [permissions.IsAuthenticated, IsAdmin]
    throttle_classes = [UserListRateThrottle]