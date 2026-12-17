FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY frontend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY frontend/app.py /app/app.py
COPY frontend/components /app/components

EXPOSE 8501
CMD ["sh", "-c", "export AEGISMAIL_API_URL=\"http://${AEGISMAIL_API_URL}:8000\"; exec streamlit run app.py --server.address 0.0.0.0 --server.port ${PORT:-8501} --browser.gatherUsageStats false"]
