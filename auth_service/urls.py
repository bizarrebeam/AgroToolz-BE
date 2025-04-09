from django.urls import path
from django.http import HttpResponse
from django.views.decorators.csrf import ensure_csrf_cookie
from rest_framework_simplejwt.views import TokenRefreshView
from .views import (
    RegisterAPIView, LoginAPIView, UserDetailAPIView,
    LogoutAPIView, UserListAPIView, CheckLockStatusAPIView
)

urlpatterns = [
    # CSRF endpoint untuk mendapatkan cookie - penting untuk keamanan
    path('csrf/', ensure_csrf_cookie(lambda request: HttpResponse(status=204)), name='csrf'),
    
    # API endpoints
    path('register/', RegisterAPIView.as_view(), name='register'),
    path('login/', LoginAPIView.as_view(), name='login'),
    path('logout/', LogoutAPIView.as_view(), name='logout'),
    path('token/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('me/', UserDetailAPIView.as_view(), name='me'),
    path('users/', UserListAPIView.as_view(), name='user-list'),
    
    # Tambahkan endpoint untuk check status akun
    path('account-status/', CheckLockStatusAPIView.as_view(), name='account_status'),
]