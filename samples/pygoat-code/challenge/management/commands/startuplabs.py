import os

from django.conf import settings
from django.core.management.base import BaseCommand
import docker

from challenge.models import Lab
