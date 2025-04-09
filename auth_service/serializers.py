from django.contrib.auth import authenticate
from django.utils import timezone  # Tambahkan ini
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
        # Sanitasi input untuk mencegah XSS - gunakan bleach tanpa membatasi input user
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

    # Tambahkan method ini di RegisterSerializer untuk format error yang lebih baik
    def to_representation(self, instance):
        # Ini akan dijalankan ketika serializer merender respons sukses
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
        # Sanitasi input
        value = bleach.clean(value)
        return value
    
    def validate(self, data):
        # Perlu context untuk mengakses request
        request = self.context.get('request')
        
        try:
            # Cari user berdasarkan email
            user = User.objects.get(email=data['email'])
            
            # Cek lockout berdasarkan model User
            if user.is_account_locked:
                # Hitung waktu yang tersisa dalam menit
                time_remaining = (user.account_locked_until - timezone.now()).total_seconds() // 60
                # Format waktu yang lebih user-friendly
                if time_remaining > 60:
                    hours = int(time_remaining // 60)
                    minutes = int(time_remaining % 60)
                    time_str = f"{hours} jam {minutes} menit" if minutes > 0 else f"{hours} jam"
                else:
                    time_str = f"{int(time_remaining)} menit"
                
                raise serializers.ValidationError(
                    f'Akun terkunci karena terlalu banyak percobaan login gagal. '
                    f'Silakan coba lagi dalam {time_str} (atau hubungi administrator).'
                )
        except User.DoesNotExist:
            # Jangan beritahu penyerang bahwa user tidak ada
            pass
            
        # Autentikasi user
        user = authenticate(request=request, username=data['email'], password=data['password'])
        
        if not user:
            # Record login failure jika user ditemukan
            try:
                user = User.objects.get(email=data['email'])
                user.record_login_failure()
                
                # Tambahkan log untuk debug
                print(f"Login gagal untuk {data['email']} - Percobaan ke-{user.failed_login_attempts}")
                
                # Check if account just got locked
                if user.is_account_locked:
                    print(f"Akun {data['email']} terkunci sampai {user.account_locked_until}")
                    # Tambahkan pesan lebih eksplisit untuk attempt ke-5 (saat pertama kali terkunci)
                    if user.failed_login_attempts >= 5:
                        time_remaining = 30  # default 30 menit
                        raise serializers.ValidationError(
                            'Akun terkunci karena terlalu banyak percobaan login gagal. '
                            f'Silakan coba lagi dalam {time_remaining} menit.'
                        )
            except User.DoesNotExist:
                pass
                
            # Delay untuk mencegah timing attacks
            import time
            time.sleep(1)
            
            # Pesan error yang tidak spesifik
            raise serializers.ValidationError('Email atau password salah.')
        
        if not user.is_active:
            raise serializers.ValidationError('Akun dinonaktifkan.')
            
        # Reset login failure counters setelah berhasil login
        user.reset_login_failures()
        
        # Tambahkan log untuk mencatat status akun
        print(f"Login attempt for {data['email']} - Account locked: {user.is_account_locked}, Lock expires: {user.account_locked_until}")
            
        data['user'] = user
        return data

