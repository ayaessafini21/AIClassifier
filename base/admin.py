from django.contrib import admin
from base.models import CustomUser,Organization,DbConnection,SensitiveInfo
# Register your models here.
admin.site.register(CustomUser)
admin.site.register(Organization)
admin.site.register(DbConnection)
admin.site.register(SensitiveInfo)