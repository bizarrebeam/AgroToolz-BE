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

