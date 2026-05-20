# SecureCipher Lab

网络信息安全密码算法编程课程项目。项目提供可视化网页界面、命令行入口和 HTTP 接口，用于演示并测试常见编码、哈希、对称加密和公钥密码算法。

## 功能概览

- 编码算法：`Base64`、`UTF-8`
- 哈希算法：`SHA1`、`SHA256`、`SHA3-256`、`RIPEMD160`
- 消息认证与密钥派生：`HMAC-SHA1`、`HMAC-SHA256`、`PBKDF2`
- 对称加密：`AES`、`SM4`、`RC6`
- 公钥密码：`RSA-1024`、`RSA-SHA1`、`ECC-160`、`ECDSA`
- 交互方式：网页界面、CLI、REST API

## 运行环境

- Python `3.10+`
- 建议先创建虚拟环境

## 安装依赖

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

如果你使用 Anaconda，也可以直接在当前环境执行：

```powershell
pip install -r requirements.txt
```

## 启动网页界面

```powershell
python app.py
```

启动后访问：

- [http://127.0.0.1:5000](http://127.0.0.1:5000)

网页端提供：

- 可视化算法选择和参数输入
- 原始 JSON 请求编辑区
- 接口响应展示区
- 最近生成密钥回填

## 命令行调用

### 方式 1：通过标准输入传入 JSON

```powershell
$json = '{"algorithm":"sha256","action":"digest","data":"abc"}'
$json | python main.py --compact
```

### 方式 2：通过文件传入 JSON

```powershell
python main.py --request-file request.json
```

示例输出：

```json
{
  "status": 0,
  "message": "success",
  "category": "hash",
  "algorithm": "sha256",
  "action": "digest",
  "result": {
    "digest": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  }
}
```

## HTTP 接口

### 健康检查

```http
GET /health
```

### 核心接口

```http
POST /api/run
Content-Type: application/json
```

请求体示例：

```json
{
  "algorithm": "aes",
  "action": "encrypt",
  "data": "Network Security",
  "input_format": "utf8",
  "key": "00112233445566778899aabbccddeeff",
  "key_format": "hex",
  "iv": "000102030405060708090a0b0c0d0e0f",
  "iv_format": "hex",
  "mode": "cbc"
}
```

成功响应格式：

```json
{
  "status": 0,
  "message": "success",
  "category": "symmetric",
  "algorithm": "aes",
  "action": "encrypt",
  "result": {
    "output": "5ee33b9dcb3f6498db49d126a86d8fce",
    "mode": "cbc"
  }
}
```

字段说明：

- `status`：`0` 表示成功，`1` 表示失败
- `message`：执行结果说明
- `category`：算法类别
- `algorithm`：算法名称
- `action`：操作类型
- `result`：具体输出结果

## 常见请求参数

- 通用字段：`algorithm`、`action`
- 数据字段：`data`
- 编码字段：`input_format`、`output_format`
- 对称加密字段：`key`、`key_format`、`iv`、`iv_format`、`mode`
- HMAC 字段：`key`、`key_format`
- PBKDF2 字段：`password`、`salt`、`iterations`、`dklen`、`hash`
- RSA 字段：`public_key_pem`、`private_key_pem`、`padding`
- ECC/ECDSA 字段：`private_key_hex`、`public_key_hex`、`peer_public_key_hex`、`signature`

## 测试

项目内置 `unittest` 测试：

```powershell
python -m unittest -v self_test.py
```

测试覆盖：

- 编码与解码
- 哈希与 HMAC
- PBKDF2
- AES / SM4 / RC6 加解密
- RSA / RSA-SHA1
- ECC-160 / ECDSA
- Flask 路由

## 项目结构

```text
SecureCipher Lab/
+- app.py                  # Flask Web 服务入口
+- main.py                 # CLI 入口
+- self_test.py            # 自动化测试
+- build_report.py         # 报告生成脚本
+- requirements.txt        # Python 依赖
+- securecipher_lab/
   +- api.py               # 请求分发
   +- encoding_hash.py     # 编码、哈希、HMAC、PBKDF2
   +- symmetric.py         # AES、SM4、RC6
   +- public_key.py        # RSA、ECC、ECDSA
   +- utils.py             # 通用工具函数
+- templates/
   +- index.html           # 页面模板
+- static/
   +- css/style.css        # 页面样式
   +- js/app.js            # 前端交互逻辑
```

## 说明

- 本项目默认前后端运行在同一 Flask 服务中。
- `SHA3` 在实现中对应 `SHA3-256`。
- `ECC-160` 与 `ECDSA` 使用 `secp160r1` 曲线。
