from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET
from django.contrib.auth.decorators import login_required
from django.db.models import Sum
from .models import LabCompletion, LabScore, UserAchievement, AchievementMilestone
