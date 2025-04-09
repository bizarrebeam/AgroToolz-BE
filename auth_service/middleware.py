from django.http import HttpResponse
import re
import json
import bleach
import logging

# Setup logging
logger = logging.getLogger(__name__)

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
                            logger.warning(f"SQL Injection detected: {body_str[:50]}... - Sanitizing")
                    
                    # Check for XSS
                    for pattern in self.xss_compiled_patterns:
                        if pattern.search(body_str):
                            logger.warning(f"XSS Attack detected: {body_str[:50]}... - Sanitizing")
                    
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
                logger.error(f"Error in SecuritySanitizationMiddleware: {str(e)}")
                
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