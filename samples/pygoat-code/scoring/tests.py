from io import StringIO
import json
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import TestCase
from django.urls import NoReverseMatch, reverse

from challenge.models import Challenge, Lab, UserChallenge
from scoring.models import AchievementMilestone, DifficultyLevel, LabScore, ScoringSettings, UserAchievement


from scoring.scoring_engine import compute_score
from scoring.services import complete_tracking, start_tracking
