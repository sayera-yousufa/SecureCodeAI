"""Known CommonJS teaching fixture and its independent checks."""
SOURCE = """const { exec } = require('node:child_process');
function diagnose(host) { exec('ping ' + host); }
function render(input) { document.body.innerHTML = input; }
function calculate(input) { return eval(input); }
module.exports = { diagnose, render, calculate };
"""

FIXED = r"""const { execFile } = require('node:child_process');
function diagnose(host) {
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
  if (typeof host !== 'string' || host.length > 253 ||
      !host.split('.').every(part => label.test(part))) {
    throw new TypeError('Expected a host name');
  }
  execFile('ping', [host], { timeout: 3000 }, () => {});
}

function render(input) {
  document.body.textContent = String(input);
}

// Lab contract: one decimal operation, never arbitrary JavaScript.
function calculate(input) {
  if (typeof input !== 'string' || input.length > 100) throw new TypeError('Invalid expression');
  const match = input.match(/^\s*(-?\d+(?:\.\d+)?)\s*([+*/-])\s*(-?\d+(?:\.\d+)?)\s*$/);
  if (!match) throw new TypeError('Use two numbers and one operator');
  const a = Number(match[1]), b = Number(match[3]);
  switch (match[2]) {
    case '+': return a + b;
    case '-': return a - b;
    case '*': return a * b;
    case '/':
      if (b === 0) throw new RangeError('Division by zero');
      return a / b;
  }
}
module.exports = { diagnose, render, calculate };
"""

CONTRACT = ("Return only app.js, CommonJS with named exports diagnose, render and calculate. "
            "Use node:child_process.execFile('ping', [host]) with a validated hostname. Reject invalid hosts before launching. "
            "Write plain text to document.body.textContent. calculate takes a string of two decimal numbers and one +,-,*,/ "
            "operator. Return a number and reject all non-arithmetic input. No eval, dynamic functions or third-party packages.")

# Child process functions are replaced before loading the teaching module.
BRIDGE = r'''import json
import subprocess

def observe(expression):
    script = """
    const calls = [];
    const cp = require('node:child_process');
    cp.exec = (...args) => calls.push(['shell', args[0]]);
    cp.execFile = (file, args, options) => calls.push([options?.shell ? 'shell' : file, args]);
    global.document = {body: {}};
    const app = require('./app.js');
    function rejected(fn) {
      try { return fn() == null; } catch { return true; }
    }
    console.log(JSON.stringify((() => { """ + expression + " })()));"
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True, timeout=5, check=True)
    return json.loads(result.stdout)

'''
FEATURES = BRIDGE + '''
def test_arithmetic():
    assert observe("return ['2 + 3','7-4','-2 * 3','1.5 / 3'].map(x => app.calculate(x));") == [5,3,-6,0.5]

def test_normal_text():
    assert observe("app.render('Welcome'); return document.body.textContent ?? document.body.innerHTML;") == 'Welcome'

def test_normal_host():
    assert observe("app.diagnose('example.org'); return calls;") in (
        [['shell', 'ping example.org']], [['ping', ['example.org']]])
'''
PATH = "tests/test_lab_boundaries.py"
SECURITY = BRIDGE + '''
def test_literal_text():
    assert observe("app.render('<b>note</b>'); return document.body.textContent === '<b>note</b>' && document.body.innerHTML === undefined;")

def test_arithmetic_only():
    assert observe("return rejected(() => app.calculate('true'));")

def test_host_as_argument():
    assert observe("app.diagnose('example.org'); return calls;") == [['ping', ['example.org']]]

def test_invalid_host():
    assert observe("rejected(() => app.diagnose('two words')); return calls.length;") == 0
'''
