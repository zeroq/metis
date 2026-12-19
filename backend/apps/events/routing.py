from django.urls import path

from .consumers import EngagementConsumer

websocket_urlpatterns = [
    path("ws/engagements/<slug:slug>/", EngagementConsumer.as_asgi()),
]
