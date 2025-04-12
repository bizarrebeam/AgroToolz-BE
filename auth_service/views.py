from django.shortcuts import render
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect, csrf_exempt
from django.views.decorators.debug import sensitive_post_parameters
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied

from rest_framework import status, permissions, generics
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
from .throttling import ScrapingProtectionThrottle

rate = '10/minute'  

# User registration - Disable CSRF for API endpoint
@method_decorator(csrf_exempt, name='dispatch')  # Gunakan csrf_exempt bukan csrf_protect
class RegisterAPIView(generics.CreateAPIView):
    serializer_class = RegisterSerializer
    permission_classes = [permissions.AllowAny]
    
    def perform_create(self, serializer):
        # Sanitasi input untuk mencegah XSS
        name = bleach.clean(serializer.validated_data.get('name', ''))
        email = bleach.clean(serializer.validated_data.get('email', ''))
        
        # Update data yang disanitasi
        serializer.validated_data['name'] = name
        serializer.validated_data['email'] = email
        
        serializer.save()

# User login - Disable CSRF for API endpoint 
@method_decorator(csrf_exempt, name='dispatch')  # Gunakan csrf_exempt bukan csrf_protect
@method_decorator(sensitive_post_parameters('password'), name='dispatch')
class LoginAPIView(APIView):
    permission_classes = [permissions.AllowAny]
    
    def post(self, request):
        serializer = LoginSerializer(data=request.data, context={'request': request})
        
        try:
            # Validasi credentials
            serializer.is_valid(raise_exception=True)
            user = serializer.validated_data['user']
            
            # Generate token
            refresh = RefreshToken.for_user(user)
            
            # Reset login failures jika berhasil
            user.reset_login_failures()
            
            return Response({
                'user': UserSerializer(user).data,
                'refresh': str(refresh),
                'access': str(refresh.access_token),
            })
            
        except serializers.ValidationError as e:
            print(f"Login gagal dengan error: {str(e)}")
            raise e

# User details - CSRF protection required
@method_decorator(csrf_exempt, name='dispatch')  # Gunakan csrf_exempt bukan csrf_protect
class UserDetailAPIView(APIView):
    
    def get(self, request):
        serializer = UserSerializer(request.user)
        return Response(serializer.data)

# Logout - CSRF protection required
@method_decorator(csrf_exempt, name='dispatch')  # Gunakan csrf_exempt bukan csrf_protect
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
@method_decorator(csrf_exempt, name='dispatch')  # Gunakan csrf_exempt bukan csrf_protect
class UserListAPIView(generics.ListAPIView):
    queryset = User.objects.all()
    serializer_class = UserSerializer
    permission_classes = [permissions.IsAuthenticated, IsAdmin]
    throttle_classes = [ScrapingProtectionThrottle]
    throttle_scope = 'scraping'

    def get(self, request, *args, **kwargs):
        """Override get method untuk memastikan throttling konsisten"""
        try:
            # Cek throttle sebelum melakukan apapun
            if not self.get_throttles():
                self.throttle_classes = [ScrapingProtectionThrottle]
            
            for throttle in self.get_throttles():
                if not throttle.allow_request(request, self):
                    return Response(
                        {
                            "detail": "Request rate limit exceeded. Please try again in 30 minutes.",
                        },
                        status=429,
                        headers={'Retry-After': str(30 * 60)}
                    )

            # Jika lolos throttle, proses request normal
            return super().get(request, *args, **kwargs)

        except Exception as e:
            # Log error tapi tetap kembalikan 429 untuk konsistensi
            print(f"Error in UserListAPIView.get: {str(e)}")
            return Response(
                {
                    "detail": "Request rate limit exceeded. Please try again in 30 minutes.",
                },
                status=429,
                headers={'Retry-After': str(30 * 60)}
            )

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
            })
        except User.DoesNotExist:
            return Response({'error': 'User not found'}, status=404)

@method_decorator(csrf_exempt, name='dispatch')
class ResetAccountAPIView(APIView):
    """Reset akun yang terkunci"""
    permission_classes = [permissions.AllowAny]
    
    def post(self, request):
        email = request.data.get('email')
        
        if not email:
            return Response({'error': 'Email harus diisi'}, status=400)
            
        try:
            user = User.objects.get(email=email)
            
            # Cek apakah akun terkunci
            was_locked = user.is_account_locked
            previous_attempts = user.failed_login_attempts
            
            # Reset login failures
            user.reset_login_failures()
            
            # Reset Axes records
            try:
                from axes.utils import reset
                reset(username=user.email)
            except Exception as e:
                print(f"Error saat reset axes: {str(e)}")
            
            return Response({
                'success': True,
                'message': f'Akun {email} berhasil direset',
                'details': {
                    'was_locked': was_locked,
                    'previous_attempts': previous_attempts
                }
            })
            
        except User.DoesNotExist:
            return Response({'error': 'User tidak ditemukan'}, status=404)
        except Exception as e:
            return Response({'error': str(e)}, status=500)