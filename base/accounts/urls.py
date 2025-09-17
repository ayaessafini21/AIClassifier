from django.urls import path
from .views import SignUpView, CustomLoginView, CustomLogoutView, approve_user, reject_user, redirect_pending_page
from django.views.generic import TemplateView
urlpatterns = [
    path('signup/', SignUpView.as_view(), name='signup'),
    path('login/', CustomLoginView.as_view(), name='login'),
    path('logout/', CustomLogoutView.as_view(), name='logout'),
    path('pending/approve/<str:token>/', approve_user, name='approve_user'),
    path('pending/reject/<str:token>/', reject_user, name='reject_user'),
    path(
        'pending-approval/', 
        TemplateView.as_view(template_name='pendingapproval.html'), 
        name='pending_approval'
    ),
]