FROM python:3.11-slim
WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core && apt-get clean
COPY backend ./backend
COPY experiments ./experiments
COPY samples/generic_vulns.csv samples/nmap_sample.xml samples/semgrep_sample.json samples/trivy_sample.json samples/zap_sample.json ./samples/
WORKDIR /app/backend
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
