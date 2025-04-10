from django.http import HttpResponse, JsonResponse
import re
import json
import bleach
import logging
import time

logger = logging.getLogger('auth_service')

class SecurityHeadersMiddleware:
    """Middleware untuk menambahkan header keamanan"""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        
        # Security Headers
        response['X-Content-Type-Options'] = 'nosniff' 
        response['X-XSS-Protection'] = '1; mode=block'
        response['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        response['X-Frame-Options'] = 'DENY'
        response['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        
        return response

class SecuritySanitizationMiddleware:
    """Middleware untuk sanitasi XSS dan SQL injection"""
    def __init__(self, get_response):
        self.get_response = get_response
        # Pattern SQL injection yang lebih spesifik
        self.sql_patterns = [
            r'(\%27|\')\s*(\-\-)',  # SQL comment
            r'(\%27|\')\s*union\s+select',  # UNION SELECT
            r'exec\s+xp_\w+',  # Stored procedure exec
            r'drop\s+table',  # DROP TABLE
            r'delete\s+from',  # DELETE FROM
            r'update\s+\w+\s+set',  # UPDATE SET
            r'insert\s+into',  # INSERT INTO
        ]
        self.compiled_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.sql_patterns]
        
        # Pattern XSS yang umum
        self.xss_patterns = [
            r'<script.*?>',  # <script> tag
            r'javascript\s*:',  # javascript: protocol
            r'on\w+=',  # event handlers (onclick, onload, etc.)
            r'alert\s*\(',  # alert()
            r'eval\s*\(',  # eval()
        ]
        self.xss_compiled_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.xss_patterns]

    def __call__(self, request):
        if request.method in ['POST', 'PUT', 'PATCH']:
            # Sanitasi body untuk POST, PUT, PATCH requests
            try:
                # Handle JSON data
                if hasattr(request, 'body') and request.body:
                    body_str = request.body.decode('utf-8')
                    
                    # Check for SQL Injection
                    for pattern in self.compiled_patterns:
                        if pattern.search(body_str):
                            logger.warning(f"SQL Injection detected: {body_str[:50]}...")
                    
                    # Check for XSS
                    for pattern in self.xss_compiled_patterns:
                        if pattern.search(body_str):
                            logger.warning(f"XSS Attack detected: {body_str[:50]}...")
                    
                    # Parse and sanitize JSON data
                    try:
                        data = json.loads(body_str)
                        sanitized_data = self.sanitize_data(data)
                        
                        # Replace request._body with sanitized data
                        request._body = json.dumps(sanitized_data).encode('utf-8')
                        
                        # Also update request.POST for Django's form processing
                        if hasattr(request, '_post'):
                            request._post = sanitized_data
                            
                    except json.JSONDecodeError:
                        # Not JSON data, sanitize form data instead
                        if hasattr(request, 'POST'):
                            sanitized_post = {}
                            for key, value in request.POST.items():
                                if isinstance(value, str):
                                    sanitized_post[key] = bleach.clean(value)
                                else:
                                    sanitized_post[key] = value
                            request._post = sanitized_post
            except Exception as e:
                logger.error(f"Error in SecuritySanitizationMiddleware:\n    {str(e)}")
                
        return self.get_response(request)
    
    def sanitize_data(self, data):
        """Recursively sanitize data in dictionaries and lists"""
        if isinstance(data, dict):
            return {k: self.sanitize_data(v) for k, v in data.items()}
        elif isinstance(data, list):
            return [self.sanitize_data(item) for item in data]
        elif isinstance(data, str):
            return bleach.clean(data)
        else:
            return data

class PreventDuplicateLoginMiddleware:
    """Middleware to prevent duplicate login requests from browser refresh"""
    
    def __init__(self, get_response):
        self.get_response = get_response
        self.request_history = {}  # Store request history with timestamps
        
    def __call__(self, request):
        # Only process POST requests to login endpoint
        if request.method == 'POST' and request.path.endswith('/login/'):
            # Generate a unique key based on user IP and POST data
            client_ip = self.get_client_ip(request)
            request_data = str(getattr(request, 'body', b'')).strip()
            cache_key = f"{client_ip}:{request_data}"
            
            # Check if same request was made very recently (within 2 seconds)
            current_time = time.time()
            if cache_key in self.request_history:
                last_request_time = self.request_history[cache_key]
                if current_time - last_request_time < 2:  # 2 seconds threshold
                    return JsonResponse({
                        "detail": "Duplicate request detected. Please wait."
                    }, status=429)
            
            # Store current request timestamp
            self.request_history[cache_key] = current_time
            
            # Clean up old entries
            self._cleanup_history()
        
        return self.get_response(request)
    
    def get_client_ip(self, request):
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip
    
    def _cleanup_history(self):
        """Remove entries older than 10 seconds to prevent memory growth"""
        current_time = time.time()
        keys_to_remove = []
        for key, timestamp in self.request_history.items():
            if current_time - timestamp > 10:
                keys_to_remove.append(key)
        
        for key in keys_to_remove:
            self.request_history.pop(key, None)

from django.utils import timezone
from axes.utils import reset
from .models import User
from axes.models import AccessAttempt

class AutoUnlockExpiredAccountsMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Cek dan auto reset semua akun yang locknya sudah expired
        try:
            for user in User.objects.filter(account_locked_until__isnull=False):
                if user.account_locked_until <= timezone.now():
                    print(f"Auto unlocking expired lock for {user.email}")
                    print(f"  - Failed attempts: {user.failed_login_attempts}")
                    print(f"  - Locked until: {user.account_locked_until}")
                    
                    # Reset user model fields
                    user.failed_login_attempts = 0
                    user.last_failed_login = None
                    user.account_locked_until = None
                    user.save()
                    
                    # Reset axes records
                    try:
                        reset(username=user.email)
                        print(f"  - Axes records reset")
                    except Exception as e:
                        print(f"  - Error resetting axes: {str(e)}")

            # Reset axes attempts jika ada yang expired
            AccessAttempt.objects.filter(
                attempt_time__lte=timezone.now() - timezone.timedelta(minutes=1)
            ).delete()

        except Exception as e:
            print(f"Error in auto unlock middleware: {str(e)}")

        return self.get_response(request)