from django.urls import path, include
from django.contrib.auth import views as auth_views
from django.views.generic import TemplateView
from base.accounts.forms import CustomUserCreationForm
from base.views import Homeview, MainView, ResultView


urlpatterns = [  # Changed from url_patterns to urlpatterns
   path('', Homeview.as_view(), name='home'),  # Changed from ' ' to ''
   path('accounts/', include('base.accounts.urls')),
   path('main/', MainView.as_view(), name='main'),
   path('results/',ResultView.as_view(),name='results')
]