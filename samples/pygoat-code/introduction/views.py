import random
import string
from functools import wraps

from django.contrib import messages
from django.contrib.auth import login
from django.conf import settings
from django.http import HttpResponse, HttpResponseBadRequest
from django.shortcuts import redirect, render
from django.views.decorators.csrf import csrf_exempt

from challenge.models import Lab
from challenge.views import _sanitize_image_name, _sanitize_username

from .forms import NewUserForm
