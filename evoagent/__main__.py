# 将 python -m evoagent 转交给 HTTP 服务入口。
from .api import run


# 通过 python -m evoagent 执行时进入服务入口。
if __name__ == "__main__":
    run()

