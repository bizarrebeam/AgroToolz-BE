from django.http import HttpResponse
import re

class SecurityHeadersMiddleware:
    """Middleware untuk menambahkan header keamanan"""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        
        # Security Headers
        response['X-Content-Type-Options'] = 'nosniff'  # Mencegah MIME-sniffing
        response['X-XSS-Protection'] = '1; mode=block'  # Proteksi XSS pada browser lama
        response['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'  # HSTS
        response['X-Frame-Options'] = 'DENY'  # Mencegah clickjacking
        response['Referrer-Policy'] = 'strict-origin-when-cross-origin'  # Kontrol informasi referrer
        
        return response

class SQLInjectionProtectionMiddleware:
    """Middleware untuk mendeteksi dan mencegah SQL injection"""
    def __init__(self, get_response):
        self.get_response = get_response
        # Pattern berbahaya yang mungkin mengindikasikan SQL injection
        self.sql_patterns = [
            r'(\%27)|(\')|(\-\-)|(\%23)|(#)',
            r'((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))',
            r'((\%27)|(\'))union',
            r'exec(\s|\+)+(s|x)p\w+',
            r'UNION\s+ALL\s+SELECT\s+'
        ]
        self.compiled_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.sql_patterns]

    def __call__(self, request):
        # Periksa body pada request POST, PUT, PATCH
        if request.method in ['POST', 'PUT', 'PATCH']:
            for key, value in request.POST.items():
                for pattern in self.compiled_patterns:
                    if isinstance(value, str) and pattern.search(value):
                        return HttpResponse('Access denied: Possible SQL injection detected', status=403)
            
            # Juga periksa data JSON
            if hasattr(request, 'body'):
                try:
                    body_str = request.body.decode('utf-8')
                    for pattern in self.compiled_patterns:
                        if pattern.search(body_str):
                            return HttpResponse('Access denied: Possible SQL injection detected', status=403)
                except:
                    pass
        
        return self.get_response(request)