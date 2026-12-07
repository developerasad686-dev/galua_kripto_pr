from django.urls import path
from . import views

urlpatterns = [
    path('', views.index, name='index'),
    path('api/calculate/', views.api_calculate, name='api_calculate'),
    path('api/analyze/', views.api_analyze_field, name='api_analyze'),
]
