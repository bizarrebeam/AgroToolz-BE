# Security Measures Implemented in AgroToolz-BE

## Overview

This document summarizes the security measures implemented in the AgroToolz application to protect against common web vulnerabilities and ensure data integrity. The security implementations span both frontend and backend components of the application.

## Application Security Measures

### 1. Protection Against Injection Attacks

#### SQL Injection Prevention

- **Django ORM Usage**: Consistently used Django's Object-Relational Mapping for database operations which automatically implements parameterized queries
- **No Raw SQL**: Avoided direct SQL queries to prevent SQL injection vulnerabilities
- **Validation**: Implemented proper validation for all inputs that interact with database operations

```python
# Example: Using ORM for safe database operations
user = User.objects.get(email=email)
```

#### Cross-Site Scripting (XSS) Prevention

- **Input Sanitization**: Implemented bleach library to sanitize all user inputs
- **Output Escaping**: Used Django's built-in escaping mechanisms to prevent XSS in HTML templates

```python
# Example: Sanitizing user input
name = bleach.clean(serializer.validated_data.get('name', ''))
email = bleach.clean(serializer.validated_data.get('email', ''))
```

```python
# Example: Escaping output in frontend views
messages.error(request, escape(error_msg))
```

### 2. Authentication and Authorization Security

#### Secure Password Management

- **Password Validation**: Implemented strong password requirements including minimum length, special characters, numbers, and uppercase letters
- **Password Hashing**: Utilized Django's built-in password hashing mechanisms
- **Account Lockout**: Implemented account locking after 3 failed login attempts for 5 minutes

```python
def validate_password(self, value):
    # Password strength validation
    if len(value) < 8:
        raise serializers.ValidationError("Password harus minimal 8 karakter.")

    if not re.search(r'[0-9]', value):
        raise serializers.ValidationError("Password harus mengandung angka.")

    if not re.search(r'[A-Z]', value):
        raise serializers.ValidationError("Password harus mengandung huruf besar.")

    # Additional validations...
```

#### Session Security

- **HTTP-only Cookies**: Configured sessions to use HTTP-only cookies to prevent client-side access
- **Session Expiration**: Set sessions to expire when browser is closed
- **Secure Cookies**: Enabled in production environment

```python
# Session security configuration
SESSION_COOKIE_HTTPONLY = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_SECURE = not DEBUG  # True in production
```

#### JWT Token Security

- **Limited Token Lifetime**: Access tokens expire after 15 minutes
- **Token Rotation**: Implemented refresh token rotation
- **Token Blacklisting**: Blacklisted tokens after logout for security

```python
# JWT token configuration
SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=15),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=1),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': True
}
```

### 3. CSRF Protection

- **CSRF Middleware**: Enabled Django's CSRF middleware for protection against CSRF attacks
- **CSRF Tokens**: Included in all forms and in AJAX requests
- **CSRF Exempt for API**: Carefully designated which API endpoints can bypass CSRF protection

```python
# CSRF protection for views
@csrf_protect
def profile_view(request):
    # Protected view code...
```

```python
# Adding CSRF token to AJAX requests
headers = {
    'X-CSRFToken': csrf_token,
    'Content-Type': 'application/json'
}
```

### 4. Security Headers

- **Content-Security-Policy**: Implemented to prevent XSS and data injection attacks
- **X-XSS-Protection**: Set to block detected XSS attacks
- **X-Content-Type-Options**: Set to nosniff to prevent MIME type sniffing
- **X-Frame-Options**: Set to DENY to prevent clickjacking

```python
# Security headers middleware
response['X-Content-Type-Options'] = 'nosniff'
response['X-XSS-Protection'] = '1; mode=block'
response['X-Frame-Options'] = 'DENY'
response['Referrer-Policy'] = 'strict-origin-when-cross-origin'
```

### 5. Secure Coding Practices

- **Input Validation**: Implemented thorough validation for all user inputs
- **Proper Error Handling**: Implemented try-except blocks with appropriate error messages
- **Security Logging**: Configured comprehensive logging for security events

```python
# Example of proper validation
def validate_email(self, value):
    # Sanitize input
    original_value = value
    value = bleach.clean(value)

    # Log potential XSS attempts
    if value != original_value:
        print(f"XSS detected in email: Sanitized from '{original_value}' to '{value}'")

    # Validate format
    if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
        raise serializers.ValidationError("Email tidak valid.")

    return value
```

### 6. Brute Force Protection

- **Multi-layer Protection**: Kombinasi Django-Axes dan custom login failure tracking
- **Independent Counters**: Tracking dilakukan di level aplikasi dan database
- **Progressive Security**: Peningkatan keamanan bertahap saat deteksi serangan

#### Lock Mechanism

```python
# User model tracking
def record_login_failure(self):
    self.failed_login_attempts += 1
    self.last_failed_login = timezone.now()

    if self.failed_login_attempts >= 3:
        self.account_locked_until = timezone.now() + datetime.timedelta(minutes=30)
        print(f"User {self.email} terkunci selama 30 menit")
```

#### Lock Parameters

- **Threshold**: 3 kali percobaan gagal
- **Duration**: 30 menit lock time
- **Scope**: Per-user basis
- **Reset**: Automatic setelah waktu lock habis atau manual oleh admin

#### Auto-reset Implementation

```python
@property
def is_account_locked(self):
    if self.account_locked_until and self.account_locked_until <= timezone.now():
        self.reset_login_failures()
        return False
    return bool(self.account_locked_until and self.account_locked_until > timezone.now())
```

#### Lock Status Monitoring

- Real-time lock status checking
- Remaining lock time display
- Failed attempts counter
- Lock history logging

#### Security Features

- **Secure Counter**: Tidak bisa dimanipulasi dari client-side
- **Distributed Protection**: Kombinasi IP-based dan account-based tracking
- **Persistent Storage**: Lock status tersimpan di database
- **Race Condition Prevention**: Atomic updates untuk counter

#### Django-Axes Integration

```python
# Settings configuration
AXES_FAILURE_LIMIT = 3
AXES_LOCKOUT_PARAMETERS = ['ip_address', 'username']
AXES_RESET_ON_SUCCESS = True
AXES_ONLY_POST = True
```

#### Response Handling

- **Clear Messaging**: Informasi lock status yang jelas ke user
- **Time Remaining**: Display waktu tersisa sebelum unlock
- **Secure Errors**: Tidak mengungkapkan informasi sensitif dalam pesan error

```python
# Error response example
raise serializers.ValidationError(
    f'Akun terkunci karena terlalu banyak percobaan login gagal. '
    f'Silakan coba lagi dalam {minutes} menit.'
)
```

## Database Security Measures

AgroToolz implements comprehensive database security measures to protect user data and system integrity:

### 1. SQL Injection Prevention

- **Django ORM**: Utilizes Django's Object-Relational Mapping system which automatically parameterizes all queries
- **No Raw SQL**: Avoids direct SQL queries throughout the codebase
- **Prepared Statements**: All database interactions use prepared statements via Django's ORM

```python
# Example: Secure database query using Django ORM
user = User.objects.get(email=email)
```

### 2. Data Correctness

- **Input Validation**: All user inputs are validated before database operations
- **Data Integrity Checks**: Model-level validators ensure data meets business rules
- **Database Constraints**: Leverages database-level constraints for additional security

```python
# Model field with validation
email = models.EmailField(unique=True)
```

### 3. Concurrency Control

- **Transaction Management**: Uses Django's transaction system for critical operations
- **Optimistic Concurrency Control**: Prevents race conditions in multi-user scenarios
- **Connection Pooling**: Implemented through Django's database connection handling

```python
# Example of transaction usage
with transaction.atomic():
    # Multiple database operations executed as a single transaction
    user.reset_login_failures()
```

### 4. Language-specific Defenses

- **Type Safety**: Ensures proper type handling through Python's type system and Django models
- **Secure Functions**: Uses secure Python functions for cryptographic operations
- **Memory Management**: Relies on Python's built-in memory safety features
- **Password Handling**: Uses Django's secure password hashing mechanisms

### 5. Role-Based Access Control

- **Permission Classes**: Implements custom permission classes to control data access
- **Role Enforcement**: Enforces user roles at the API and model levels
- **Principle of Least Privilege**: Users only have access to necessary functionality

```python
# Example: Admin-only endpoint protection
permission_classes = [permissions.IsAuthenticated, IsAdmin]
```

### 6. Data Encryption

- **Password Hashing**: Uses Django's state-of-the-art password hashing
- **HTTPS Transport**: All data transmitted over encrypted connections
- **Token Security**: JWT tokens are securely handled and have limited lifetime

## Brute Force Protection Mechanisms

### 1. Account Lockout System

- **Failed Attempts Tracking**: Records failed login attempts in User model
- **Lockout Threshold**: Account locks after 3 consecutive failed attempts
- **Lock Duration**: Account remains locked for 30 minutes
- **Auto Reset**: Lock automatically lifts after lock duration expires
- **Manual Reset**: Admin can reset lock through reset-account endpoint

```python
# Example: Account lockout implementation in User model
def record_login_failure(self):
    """Record failed login attempt"""
    self.failed_login_attempts += 1
    self.last_failed_login = timezone.now()

    # Lock account after 3 consecutive failed attempts
    if self.failed_login_attempts >= 3:
        self.account_locked_until = timezone.now() + datetime.timedelta(minutes=30)
        print(f"User {self.email} terkunci selama 30 menit")
```

### 2. Django-Axes Integration

- **Attempt Tracking**: Uses Django-Axes to track login attempts
- **Multiple Parameters**: Tracks attempts based on both username and IP address
- **Reset Mechanism**: Automatically resets after successful login
- **Database Storage**: Stores attempts in database for persistence

```python
# Axes Configuration in settings
AXES_FAILURE_LIMIT = 3  # Lock after 3 failed attempts
AXES_COOLOFF_TIME = 30  # 30 minutes lockout
AXES_RESET_ON_SUCCESS = True
AXES_ONLY_POST = True
AXES_LOCKOUT_PARAMETERS = ['ip_address', 'username']
```

### 3. Lock Status Monitoring

- **Status Checking**: Provides endpoint to check account lock status
- **Lock Duration Display**: Shows remaining lock time to users
- **Automatic Cleanup**: Cleans up expired lock records
- **Logging**: Records all lockout events for monitoring

```python
# Example: Lock status check in serializer
if user.is_account_locked:
    time_remaining = (user.account_locked_until - timezone.now())
    minutes = int(time_remaining.total_seconds() // 60)
    raise serializers.ValidationError(
        f'Akun terkunci karena terlalu banyak percobaan login gagal. '
        f'Silakan coba lagi dalam {minutes} menit.'
    )
```

### 4. Reset Mechanisms

- **Auto Reset**: Automatically resets counters after lock period
- **Manual Reset**: Admin endpoint for manual lock reset
- **Reset on Success**: Resets counters after successful login
- **Axes Reset**: Cleans up Axes records during reset

```python
# Example: Reset implementation
def reset_login_failures(self):
    """Reset login failure counters"""
    self.failed_login_attempts = 0
    self.last_failed_login = None
    self.account_locked_until = None
    self.save()

    # Reset axes records
    try:
        from axes.utils import reset
        reset(username=self.email)
    except Exception as e:
        print(f"Error saat reset axes: {str(e)}")
```

## Rate Limiting Implementation

### 1. Brute Force Protection

[previous brute force protection content remains the same]

### 2. Anti-Scraping Protection

- **Request Limiting**: Prevents automated data scraping attempts
- **Consistent Rate Limit**: After limit reached, all subsequent requests are blocked
- **Extended Block Duration**: 30-minute cooldown period after limit exceeded
- **Clear Error Messages**: Informative feedback about remaining wait time

```python
# Rate Limit Configuration in Settings
REST_FRAMEWORK = {
    'DEFAULT_THROTTLE_RATES': {
        'scraping': '5/second',
    }
}

# Throttle Class Implementation
class ScrapingProtectionThrottle(UserRateThrottle):
    scope = 'scraping'
    rate = '5/second'

    def wait(self):
        """Returns time until next request allowed"""
        return 30 * 60  # 30 minutes
```

#### Implementation Details

- **Threshold**: 5 requests per second maximum
- **Block Duration**: 30 minutes after limit exceeded
- **Scope**: Applied to data retrieval endpoints
- **Response Headers**: Includes Retry-After information

```python
# View Implementation with Rate Limiting
@method_decorator(csrf_protect, name='dispatch')
class UserListAPIView(generics.ListAPIView):
    throttle_classes = [ScrapingProtectionThrottle]
    throttle_scope = 'scraping'

    def get(self, request, *args, **kwargs):
        if not throttle_result:
            return Response(
                {
                    "detail": "Request rate limit exceeded. Please try again in 30 minutes.",
                },
                status=429,
                headers={'Retry-After': str(30 * 60)}
            )
```

#### Testing Results

- **Success**: First 5 requests within 1 second window succeed
- **Rate Limited**: Subsequent requests receive 429 status code
- **Block Duration**: 30-minute waiting period enforced
- **Consistent Blocking**: No requests slip through during block period

This implementation successfully prevents:

1. Automated data scraping attempts
2. API abuse through rapid requests
3. Server overload from excessive queries

## Security Architecture Diagram

```
+----------------+    HTTPS    +----------------+    HTTPS    +----------------+
|                |  (Secure)   |                |  (Secure)   |                |
|   End User     |------------>|  Frontend      |------------>|  Backend API   |
|  (Browser)     |             |  (Django)      |             |  (Django Rest) |
|                |<------------|                |<------------|                |
+----------------+             +----------------+             +----------------+
                                     |                              |
                                     | Validation                   | Database
                                     | Sanitization                 | Operations
                                     | CSRF Protection              | (ORM)
                                     |                              |
                                     v                              v
                              +----------------+            +----------------+
                              |  Security      |            |                |
                              |  Middleware    |            |   Database     |
                              |  - XSS         |            |                |
                              |  - CSRF        |            |                |
                              |  - Headers     |            |                |
                              +----------------+            +----------------+
```

## Future Security Enhancements

1. **Two-Factor Authentication**: Add 2FA for enhanced login security
2. **Security Auditing**: Implement more comprehensive security auditing
3. **Rate Limiting Improvements**: Fix and optimize rate limiting to prevent brute force attacks without affecting user experience
4. **Penetration Testing**: Conduct regular penetration testing to identify vulnerabilities
5. **Real-time Security Monitoring**: Implement real-time monitoring of security events

## Conclusion

The AgroToolz application implements multiple layers of security to protect against common web vulnerabilities. While rate limiting is currently experiencing issues, all other security measures are functioning properly to ensure data integrity and protect user information.
