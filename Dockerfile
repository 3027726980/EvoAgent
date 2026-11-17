# 构建服务镜像，包含运行依赖、后端、管理台与内置 Skill。
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
# 先安装依赖，使仅修改源码时可以复用镜像依赖层。
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY evoagent ./evoagent
COPY web ./web
COPY skills ./skills
EXPOSE 8080
CMD ["python", "-m", "evoagent"]

