from django.db import models
from django.db.models.signals import post_save
from django.dispatch import receiver



from .models import LabScore
from .scoring_engine import compute_score






















from .models import ScoringSettings
from .scoring_engine import check_milestones
from challenge.models import Challenge, Lab























from .models import LabCompletion, ScoringSettings
from challenge.models import Challenge, Lab
