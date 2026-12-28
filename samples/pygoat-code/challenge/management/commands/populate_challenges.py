import json
import os
from django.core.management.base import BaseCommand
from challenge.models import Challenge
from scoring.models import DifficultyLevel, ScoringSettings
