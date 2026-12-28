from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.views.generic import View
from .models import Challenge, UserChallenge, Lab
from scoring.services import start_tracking, complete_tracking
import docker


import fcntl


import hashlib
import hmac
import io
import json
import os
import tarfile
import tempfile
from contextlib import contextmanager
import re
from django.conf import settings
import time
import requests
