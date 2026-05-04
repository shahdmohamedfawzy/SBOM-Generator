"""
Demo Mixed Project - Python Side
Microservice that works alongside the Java Spring Boot backend
"""

import requests
import flask
import numpy as np
import pandas as pd
import sqlalchemy
import celery
import redis
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()

app = flask.Flask(__name__)

@app.route("/health")
def health():
    return flask.jsonify({"status": "ok", "service": "python-microservice"})

if __name__ == "__main__":
    app.run(port=5001)