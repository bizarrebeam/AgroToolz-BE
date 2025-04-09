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
        if self.account_locked_until and self.account_locked_until > timezone.now():
            return True
        return False

    def record_login_failure(self):
        """Record failed login attempt"""
        self.failed_login_attempts += 1
        self.last_failed_login = timezone.now()
        
        # Lock account after 3 consecutive failed attempts (bukan 5)
        if self.failed_login_attempts >= 3:
            # Lock for 5 minutes (bukan 30 menit)
            self.account_locked_until = timezone.now() + datetime.timedelta(minutes=5)
            print(f"User {self.email} terkunci hingga {self.account_locked_until}")
        
        self.save()

    def reset_login_failures(self):
        """Reset login failure counters after successful login"""
        if self.failed_login_attempts > 0:
            print(f"Reset counter login untuk {self.email} dari {self.failed_login_attempts} ke 0")
            self.failed_login_attempts = 0
            self.last_failed_login = None
            self.account_locked_until = None
            self.save()