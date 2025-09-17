from django.db import models
from django.contrib.auth.models import AbstractBaseUser, PermissionsMixin, BaseUserManager
import uuid

class CustomUserManager(BaseUserManager):
    def create_user(self, email, username, password=None, **extra_fields):
        if not email:
            raise ValueError("The Email field must be set")
        if not username:
            raise ValueError("The Username field must be set")
        
        email = self.normalize_email(email)
        user = self.model(
            email=email,
            username=username,
            role='user',  # Always set to 'user' for regular signups
            **extra_fields
        )
        user.set_password(password)  
        user.save(using=self._db)
        return user
    
    def create_superuser(self, email, username, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        
        user = self.create_user(
            email=email, 
            username=username, 
            password=password, 
            **extra_fields
        )
        user.role = None  #its a superuser not the admin of the company
        user.save(using=self._db)
        return user

class Organization(models.Model):
    name = models.CharField(max_length=50, unique=True)
    domain = models.CharField(max_length=50, unique=True)
    admin = models.OneToOneField('CustomUser', on_delete=models.CASCADE, related_name='admin_of')

    def __str__(self):
        return self.name

class CustomUser(AbstractBaseUser, PermissionsMixin):
    username = models.CharField(max_length=30, unique=True)
    email = models.EmailField(unique=True)
    
    ROLE_CHOICES = [
        ('admin', 'Admin'),
        ('user', 'User'),
    ]
    role = models.CharField(max_length=5, choices=ROLE_CHOICES, blank=True, null=True, default='user')
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="users", null=True, blank=True)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)

    objects = CustomUserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["username"]

    def __str__(self):
        return f"{self.username}, ({self.email})"
    
    def is_company_admin(self):
        return self.role == "admin"

class PendingUser(models.Model):
    email = models.EmailField(unique=True)
    username = models.CharField(max_length=30)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)
    requested_at = models.DateTimeField(auto_now_add=True)
    approved = models.BooleanField(null=True)  # None = pending
    token = models.CharField(max_length=32, unique=True, default=uuid.uuid4().hex)

    def __str__(self):
        return f"{self.username} ({self.email}) - {self.organization.name}"
    
class DbConnection(models.Model):
    DB_TYPE_CHOICES = [
        ('mysql', 'MySQL'),
        ('postgresql', 'PostgreSQL'),
        ('sqlite', 'SQLite'),
        ('oracle', 'Oracle'),
        ('mssql', 'Microsoft SQL Server'),
    ]
    
    id = models.AutoField(primary_key=True)
    name = models.CharField(max_length=255, help_text="Database name")
    db_type = models.CharField(max_length=20, choices=DB_TYPE_CHOICES, default='mysql')
    host = models.CharField(max_length=255)
    port = models.IntegerField()
    username = models.CharField(max_length=255)
    organization = models.ForeignKey('Organization', on_delete=models.CASCADE, related_name='db_connections')
    is_active = models.BooleanField(default=True)

    class Meta:
        unique_together = ['host', 'port', 'name', 'organization']
        ordering = ['name']

    def __str__(self):
        return f"{self.name} ({self.host}:{self.port}) - {self.organization.name}"


class UserDbConnection(models.Model): 
    user = models.ForeignKey('CustomUser', on_delete=models.CASCADE, related_name='user_connections')
    connection = models.ForeignKey('DbConnection', on_delete=models.CASCADE, related_name='user_connections')
    connected_at = models.DateTimeField(auto_now_add=True)
    disconnected_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        unique_together = ['user', 'connection', 'connected_at']
        ordering = ['-connected_at']

    def __str__(self):
        return f"{self.user.email} ↔ {self.connection.name} ({self.connected_at})"

class Table(models.Model):
    id = models.AutoField(primary_key=True)
    name = models.CharField(max_length=255, help_text="Table name in the database")
    database = models.ForeignKey(DbConnection, on_delete=models.CASCADE, related_name='tables')
    
    class Meta:
        unique_together = ['name', 'database']
        ordering = ['name']
    
    def __str__(self):
        return f"{self.database.name}.{self.name}"

class SensitiveInfo(models.Model):
    id = models.AutoField(primary_key=True)
    table = models.ForeignKey(Table, on_delete=models.CASCADE, related_name='sensitive_infos')
    row_id = models.CharField(max_length=255, help_text="Primary key or row identifier from the original table")
    column_name = models.CharField(max_length=255, help_text="Column name where sensitive data was found")
    label = models.CharField(max_length=255, help_text="The detected sensitive category/type")
    original_text = models.TextField(help_text="Original text content that was detected as sensitive")
    detected_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-detected_at']
    
    def __str__(self):
        return f"{self.table.name}.{self.column_name} - {self.label} ({self.detected_at})"

