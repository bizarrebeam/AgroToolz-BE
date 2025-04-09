from django.contrib.auth import authenticate
from rest_framework import serializers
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
        # Sanitasi input untuk mencegah XSS
        value = bleach.clean(value)
        
        # Validasi format email
        if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
            raise serializers.ValidationError("Email tidak valid.")
        
        # Cek apakah email sudah terdaftar
        if User.objects.filter(email=value).exists():
            # Hindari memberitahu penyerang email mana yang sudah ada di sistem
            raise serializers.ValidationError("Email ini tidak dapat digunakan.")
        
        return value
    
    def validate_name(self, value):
        # Sanitasi input untuk mencegah XSS
        value = bleach.clean(value)
        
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
        
        # Cek account locking (penting untuk proteksi brute force)
        try:
            # Cari user berdasarkan email
            user = User.objects.get(email=data['email'])
            
            # Cek apakah akun terkunci
            if user.is_account_locked:
                raise serializers.ValidationError('Akun terkunci karena terlalu banyak percobaan login gagal. '
                                                'Silakan coba lagi nanti.')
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
            
        data['user'] = user
        return data