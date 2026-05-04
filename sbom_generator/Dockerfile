FROM python:3.11-slim

# install system dependencies
RUN apt-get update && apt-get install -y \
    graphviz \
    libxml2-dev \
    libxslt-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# set working directory
WORKDIR /app

# install python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# copy project files
COPY . .

# default entrypoint
ENTRYPOINT ["python", "cli.py"]