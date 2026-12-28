FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && groupadd --gid 10001 soc && useradd --uid 10001 --gid soc --no-create-home soc && mkdir -p /app/data && chown -R soc:soc /app
COPY --chown=soc:soc app.py investigation.py splunk_client.py ./
COPY --chown=soc:soc soc ./soc
COPY --chown=soc:soc examples ./examples
USER soc
EXPOSE 5000
CMD ["gunicorn","--bind","0.0.0.0:5000","--workers","1","--threads","4","--timeout","180","app:create_app()"]
