from django.conf import settings
from django import forms
from django.contrib.auth.forms import UserCreationForm, AuthenticationForm
from base.models import CustomUser,Organization,PendingUser
from django.core.mail import send_mail

class CustomUserCreationForm(UserCreationForm):

    class Meta:
        model = CustomUser
        fields = ('email', 'username', 'password1', 'password2')

    def clean_email(self):
        email = self.cleaned_data.get('email')
        domain = email.split('@')[-1].lower()

        try:
            organization = Organization.objects.get(domain=domain)
            admin_email = Organization.objects.get(domain=domain).admin.email
        except Organization.DoesNotExist:
            raise forms.ValidationError(
                "Your email domain is not associated with a registered company."
            )

        self.cleaned_data['organization'] = organization
        return email,admin_email


    def save(self, commit=True):
        organization = self.cleaned_data['organization']
        email = self.cleaned_data['email'][0] 
        username = self.cleaned_data.get('username')

        pending_user = PendingUser.objects.create(
            email=email,
            username=username,
            organization=organization
        )

        admin_email = self.cleaned_data['email'][1] 
        approve_link = f"https://yourapp.com/pending/approve/{pending_user.token}/"
        reject_link = f"https://yourapp.com/pending/reject/{pending_user.token}/"

        send_mail(
            subject=f"New signup request for {organization.name}",
            message=f"A new user wants access:\n\nUsername: {username}\nEmail: {email}\n\nApprove: {approve_link}\nReject: {reject_link}",
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[admin_email]
        )

        return pending_user

class CustomLoginForm(AuthenticationForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].widget.attrs.update({'placeholder': 'Email'})
        self.fields['password'].widget.attrs.update({'placeholder': 'Password'})
        #here we custom the built in form of django to log in using email and password instead of username.