# Utility file with more imports
# Parser should scan ALL .py files in the directory

import scipy
import matplotlib
import seaborn
import sklearn
import tensorflow
import torch
import fastapi
import uvicorn
import pydantic
import httpx

def plot_data(data):
    import matplotlib.pyplot as plt
    plt.plot(data)
    plt.show()

def train_model(X, y):
    from sklearn.linear_model import LinearRegression
    model = LinearRegression()
    model.fit(X, y)
    return model