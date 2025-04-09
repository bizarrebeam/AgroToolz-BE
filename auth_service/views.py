from django.shortcuts import render
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect, csrf_exempt
from django.views.decorators.debug import sensitive_post_parameters
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied

from rest_framework import status, permissions, generics, throttling
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken, BlacklistedToken
from rest_framework.exceptions import PermissionDenied
from rest_framework import serializers  

from axes.handlers.proxy import AxesProxyHandler
from axes.utils import reset as axes_reset

from .models import User
from .serializers import UserSerializer, RegisterSerializer, LoginSerializer
from .permissions import IsAdmin
import bleach

# Rate limiting untuk mencegah brute force dan scraping
class LoginRateThrottle(throttling.AnonRateThrottle):
    rate = '3/minute'  # Ubah dari 5 menjadi 3 attempts per minute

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
        try:
            # Ubah pengecekan lockout dengan coba langsung serializers
            serializer = LoginSerializer(data=request.data, context={'request': request})
            serializer.is_valid(raise_exception=True)
            
            user = serializer.validated_data['user']
            refresh = RefreshToken.for_user(user)
            
            # Log success for debugging
            print(f"Login berhasil untuk {user.email}")
            
            # Reset axes attempts setelah login berhasil
            try:
                axes_reset(username=user.email)  # Kode baru yang benar
            except Exception as e:
                print(f"Error saat reset axes: {str(e)}")
            
            return Response({
                'user': UserSerializer(user).data,
                'refresh': str(refresh),
                'access': str(refresh.access_token),
            })
        except serializers.ValidationError as e:
            # Catat percobaan login gagal di log
            print(f"Login gagal dengan error: {str(e)}")
            # Pass through error
            raise e
        except (PermissionDenied, DjangoPermissionDenied) as e:
            # Handle axes lockout
            print(f"Permission denied: {str(e)}")
            return Response({
                'detail': 'Akun terkunci karena terlalu banyak percobaan login gagal. Silakan coba lagi dalam 30 menit.'
            }, status=status.HTTP_403_FORBIDDEN)
        except Exception as e:
            print(f"Login error: {str(e)}")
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

@method_decorator(csrf_exempt, name='dispatch')
class CheckLockStatusAPIView(APIView):
    permission_classes = [permissions.AllowAny]
    
    def post(self, request):
        email = request.data.get('email')
        if not email:
            return Response({'error': 'Email required'}, status=400)
            
        try:
            user = User.objects.get(email=email)
            is_locked = user.is_account_locked
            lock_expires = user.account_locked_until
            attempts = user.failed_login_attempts
            
            return Response({
                'is_locked': is_locked,
                'lock_expires': lock_expires,
                'failed_attempts': attempts,
                'current_time': timezone.now()
            })
        except User.DoesNotExist:
            return Response({'error': 'User not found'}, status=404)