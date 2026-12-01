# MaiPDF Server — ایمیج داکر
# build:  docker build -t maipdf-server ./server
# run:    docker run -d -p 8000:8000 -v maipdf-data:/srv/server/data maipdf-server
FROM python:3.12-slim
WORKDIR /srv/server
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY web ./web
ENV MAIPDF_DATA=/srv/server/data
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
