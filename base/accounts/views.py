from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login
from django.contrib.auth.views import LoginView, LogoutView
from django.urls import reverse_lazy
from django.views.generic import CreateView
from django.contrib import messages
from .forms import CustomUserCreationForm, CustomLoginForm
from base.models import PendingUser, CustomUser
from django.conf import settings
from django.core.mail import send_mail

class SignUpView(CreateView):
    form_class = CustomUserCreationForm
    template_name = 'register.html'
    success_url = reverse_lazy('pending_approval')
    
    def form_valid(self, form):
        form.save()
        response = super().form_valid(form)
        return response
    
    def form_invalid(self, form):
        messages.error(self.request, 'Please correct the errors below.')
        return super().form_invalid(form)

def approve_user(request, token):
        pending = get_object_or_404(PendingUser, token=token)
        if pending.approved is None:
            user = CustomUser.objects.create_user(
                email=pending.email,
                username=pending.username,
                organization=pending.organization
            )
            pending.approved = True
            pending.save()
            send_mail(
            subject=f"Account approved by {user.organization}",
            message=f"The account you created previously is approved, you can login with your informations.",
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email]
            )
         

def reject_user(request, token):
        pending = get_object_or_404(PendingUser, token=token)
        if pending.approved is None:
            pending.approved = False
            pending.save()
            send_mail(
            subject=f"Account rejected by {pending.organization}",
            message=f"The account you created previously is reject, you can inform your company about that.",
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[pending.email]
            )   

class CustomLoginView(LoginView):
    form_class = CustomLoginForm
    template_name = 'login.html'
    redirect_authenticated_user = True
    #we define the form used for login, the template and enable the redirection if auth is successful.
    def get_success_url(self):
        return reverse_lazy('main')   #here we specify where to redirect.

class CustomLogoutView(LogoutView):
    next_page = reverse_lazy('login')

    #'django.contrib.sessions.middleware.SessionMiddleware',
    #'django.contrib.auth.middleware.AuthenticationMiddleware', these 2 middlewares handle the sessions and authentifications indirectly to make redirections for already logged in users