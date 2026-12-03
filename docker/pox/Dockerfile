FROM python:3.10-slim
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/noxrepo/pox.git /opt/pox
RUN pip install --no-cache-dir numpy pandas scikit-learn joblib
WORKDIR /opt/pox
EXPOSE 6633
CMD ["python3", "pox.py", "log.level", "--DEBUG", \
     "openflow.of_01", "--port=6633", "forwarding.l2_learning"]
