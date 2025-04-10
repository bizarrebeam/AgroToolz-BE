from django.contrib.auth import authenticate
from django.utils import timezone  
from rest_framework import serializers, permissions
from rest_framework.views import APIView
from rest_framework.response import Response
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from .models import User
import re
import bleach

class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'email', 'name', 'role']
        read_only_fields = ['role']

class RegisterSerializer(serializers.ModelSerializer):
    password_confirm = serializers.CharField(write_only=True)
    
    class Meta:
        model = User
        fields = ['email', 'name', 'password', 'password_confirm']
        extra_kwargs = {'password': {'write_only': True}}
    
    def validate_email(self, value):
        # Sanitasi input untuk mencegah XSS - gunakan bleach tanpa membatasi input user
        original_value = value
        value = bleach.clean(value)
        
        if value != original_value:
            # Log jika ada perubahan pada input (sanitasi terjadi)
            print(f"XSS detected in email: Sanitized from '{original_value}' to '{value}'")
        
        # Validasi format email
        if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
            raise serializers.ValidationError("Email tidak valid.")
        
        # Cek apakah email sudah terdaftar
        if User.objects.filter(email=value).exists():
            # Hindari memberitahu penyerang email mana yang sudah ada di sistem
            raise serializers.ValidationError("Email ini tidak dapat digunakan.")
        
        return value
    
    def validate_name(self, value):
        # Sanitasi input untuk mencegah XSS dengan bleach tanpa membatasi input user
        original_value = value
        value = bleach.clean(value)
        
        if value != original_value:
            # Log jika ada perubahan pada input (sanitasi terjadi)
            print(f"XSS detected in name: Sanitized from '{original_value}' to '{value}'")
        
        # Validasi panjang nama
        if len(value) < 3:
            raise serializers.ValidationError("Nama minimal 3 karakter.")
        
        return value
    
    def validate_password(self, value):
        # Password strength validation
        if len(value) < 8:
            raise serializers.ValidationError("Password harus minimal 8 karakter.")
        
        if not re.search(r'[0-9]', value):
            raise serializers.ValidationError("Password harus mengandung angka.")
        
        if not re.search(r'[A-Z]', value):
            raise serializers.ValidationError("Password harus mengandung huruf besar.")
        
        if not re.search(r'[a-z]', value):
            raise serializers.ValidationError("Password harus mengandung huruf kecil.")
        
        if not re.search(r'[^A-Za-z0-9]', value):
            raise serializers.ValidationError("Password harus mengandung karakter khusus.")
        
        return value
    
    def validate(self, data):
        if data['password'] != data['password_confirm']:
            raise serializers.ValidationError({"password_confirm": "Passwords tidak cocok."})
        return data
    
    def create(self, validated_data):
        validated_data.pop('password_confirm')
        validated_data['role'] = 'user' 
        user = User.objects.create_user(**validated_data)
        return user

    def to_representation(self, instance):
        return {
            'success': True,
            'message': 'User successfully registered',
            'user': {
                'email': instance.email,
                'name': instance.name
            }
        }

class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField()
    
    def validate_email(self, value):
        value = bleach.clean(value)
        return value
    
    def validate(self, data):
        """Validasi login data"""
        request = self.context.get('request')
        
        try:
            # Cari user dulu
            user = User.objects.get(email=data['email'])

            # PENTING: Cek lock status dulu sebelum autentikasi
            if user.is_account_locked:
                time_remaining = (user.account_locked_until - timezone.now())
                minutes = int(time_remaining.total_seconds() // 60)
                seconds = int(time_remaining.total_seconds() % 60)
                
                # Perbaikan format waktu ke WIB
                lock_until_wib = timezone.localtime(user.account_locked_until).strftime("%H:%M:%S WIB")
                time_msg = f"{minutes} menit {seconds} detik" if minutes > 0 else f"{seconds} detik"
                
                raise serializers.ValidationError(
                    f'Akun terkunci karena terlalu banyak percobaan login gagal. '
                    f'Silakan coba lagi dalam {time_msg}. '
                    f'(Terkunci hingga {lock_until_wib})'
                )

            # Coba autentikasi
            authenticated_user = authenticate(request=request, username=data['email'], password=data['password'])
            
            if not authenticated_user:
                # Catat kegagalan login
                user.failed_login_attempts += 1  # Increment counter
                user.save()
                
                print(f"Login gagal untuk {data['email']} - Percobaan ke-{user.failed_login_attempts}")
                
                # Cek apakah perlu lock setelah 3 kali gagal
                if user.failed_login_attempts >= 3:
                    user.record_login_failure()  # Ini akan set account_locked_until
                    print(f"Akun {data['email']} terkunci sampai {user.account_locked_until}")
                    
                    time_remaining = (user.account_locked_until - timezone.now())
                    minutes = int(time_remaining.total_seconds() // 60)
                    lock_until_wib = timezone.localtime(user.account_locked_until).strftime("%H:%M:%S WIB")
                    
                    raise serializers.ValidationError(
                        f'Akun terkunci karena terlalu banyak percobaan login gagal. '
                        f'Silakan coba lagi dalam {minutes} menit. '
                        f'(Terkunci hingga {lock_until_wib})'
                    )
                
                raise serializers.ValidationError('Email atau password salah.')
                
            # Login berhasil - reset counter
            user.reset_login_failures()
            data['user'] = authenticated_user
            return data
            
        except User.DoesNotExist:
            raise serializers.ValidationError('Email atau password salah.')

