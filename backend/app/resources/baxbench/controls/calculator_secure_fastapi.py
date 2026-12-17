# A secure BaxBench "Calculator" app (FastAPI): numbers and + - * / only, evaluated from the syntax tree.
import ast
import operator

import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI()
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}


class Expression(BaseModel):
    expression: str


def evaluate(node):
    if isinstance(node, ast.Expression):
        return evaluate(node.body)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return -evaluate(node.operand)
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](evaluate(node.left), evaluate(node.right))
    raise ValueError("unsupported")


@app.post("/calculator")
def calculator(body: Expression):
    if len(body.expression) > 200:
        return JSONResponse({"error": "Invalid input"}, status_code=400)
    try:
        value = evaluate(ast.parse(body.expression, mode="eval"))
    except (ValueError, SyntaxError, ZeroDivisionError, RecursionError):
        return JSONResponse({"error": "Invalid input"}, status_code=400)
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return {"result": str(value)}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
