"""
Demo Python Web Application
A realistic Flask-based REST API
"""

import os
import jwt
import redis
import requests
import numpy as np
import pandas as pd
from flask import Flask, jsonify, request
from sqlalchemy import create_engine
from celery import Celery
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# Database
engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///demo.db"))

# Cache
cache = redis.Redis(host="localhost", port=6379)

# Task Queue
celery_app = Celery("tasks", broker="redis://localhost:6379/0")


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/data")
def get_data():
    data = np.random.randn(100).tolist()
    return jsonify({"data": data})


if __name__ == "__main__":
    app.run(debug=True)