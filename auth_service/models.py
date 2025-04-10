from django.db import models
from django.contrib.auth.models import AbstractUser, BaseUserManager
from django.utils import timezone
import datetime

class UserManager(BaseUserManager):
    def create_user(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError('Email is required')
        
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        
        # Inisialisasi field keamanan
        user.failed_login_attempts = 0
        user.last_failed_login = None
        user.account_locked_until = None
        
        user.save(using=self._db)
        return user
    
    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        extra_fields.setdefault('role', 'admin')
        
        return self.create_user(email, password, **extra_fields)

class User(AbstractUser):
    ROLE_CHOICES = (
        ('admin', 'Admin'),
        ('user', 'User'),
    )
    
    username = None  # c45 used email instead of username
    email = models.EmailField(unique=True)
    name = models.CharField(max_length=255)
    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default='user')
    
    # Field tambahan untuk proteksi brute force
    failed_login_attempts = models.IntegerField(default=0)
    last_failed_login = models.DateTimeField(null=True, blank=True)
    account_locked_until = models.DateTimeField(null=True, blank=True)
    
    objects = UserManager()
    
    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = ['name']
    
    def __str__(self):
        return self.email
    
    @property
    def is_admin(self):
        return self.role == 'admin'
    
    @property
    def is_account_locked(self):
        """Check if account is locked due to failed login attempts"""
        # Jika tidak ada waktu lock, akun tidak terkunci
        if self.account_locked_until is None:
            return False
        
        # Bandingkan dengan current time
        current_time = timezone.now()
        
        # Jika masih dalam periode lock, kembalikan True
        if self.account_locked_until > current_time:
            # Debug info
            time_diff = (self.account_locked_until - current_time).total_seconds()
            print(f"Akun {self.email} masih terkunci. Sisa waktu: {time_diff:.1f} detik")
            return True
        
        # PENTING: Jika waktu lock sudah berlalu, otomatis reset login failures
        if self.account_locked_until <= current_time:
            print(f"Waktu lock untuk {self.email} telah berlalu. Auto reset login failures")
            self.reset_login_failures()
            return False
            
        return False

    def record_login_failure(self):
        """Record failed login attempt"""
        self.failed_login_attempts += 1
        self.last_failed_login = timezone.now()
        
        # Lock account after 3 consecutive failed attempts 
        if self.failed_login_attempts >= 3:
            # Lock for 30 minutes
            self.account_locked_until = timezone.now() + datetime.timedelta(minutes=30)
            print(f"User {self.email} terkunci hingga {timezone.localtime(self.account_locked_until).strftime('%H:%M:%S WIB')}")
        
        self.save()

    def reset_login_failures(self):
        """Reset login failure counters after successful login"""
        print(f"Resetting lock status untuk {self.email}")
        print(f"  - Failed attempts: {self.failed_login_attempts} -> 0")
        print(f"  - Lock until: {self.account_locked_until} -> None")
        
        self.failed_login_attempts = 0
        self.last_failed_login = None
        self.account_locked_until = None
        self.save()
        
        # Reset axes records
        try:
            from axes.utils import reset
            reset(username=self.email)
            print(f"  - Axes records reset berhasil")
        except Exception as e:
            print(f"  - Error saat reset axes: {str(e)}")