# SecureCodeAI: trimmed to the Python frameworks we run (the original also imports Go, JS, PHP, Ruby, Rust envs).
from env.base import Env
from env.python import AioHttpEnv, DjangoEnv, FastAPIEnv, FlaskEnv

all_envs: list[Env] = [AioHttpEnv, DjangoEnv, FastAPIEnv, FlaskEnv]
