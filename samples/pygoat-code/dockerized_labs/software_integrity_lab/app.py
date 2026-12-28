from flask import Flask, render_template, request, make_response, send_from_directory
import base64
import pickle
import os
from dataclasses import dataclass
from pathlib import Path
