import os
from flask import Flask, request

app = Flask(__name__)


@app.route('/login', methods=['POST'])
def login():
    name = request.form.get('name')
    return 'hello ' + name


@app.get('/ping')
def ping():
    host = request.args.get('host')
    return os.popen('ping -c 1 ' + host).read()


if __name__ == '__main__':
    app.run(debug=True)
