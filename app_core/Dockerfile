FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --uid 10001 --create-home clinic
COPY clinic /app/clinic
USER clinic
EXPOSE 8000
CMD ["gunicorn","--worker-class","gthread","--workers","2","--threads","2","--bind","0.0.0.0:8000","clinic:create_app()"]
