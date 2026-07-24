# NEU Grade Watcher

单文件的东北大学成绩监控服务。支持网页二维码登录和环境变量账密自动登录；成绩首次同步或发生变化时自动发送邮件。

## 1. 修改配置

编辑 `neu_grade_watcher.py` 顶部的用户配置：

```python
PUBLIC_BASE_URL = ""
BIND_PORT = 5559
CHECK_INTERVAL_SECONDS = 15 * 60
USE_WEBVPN = True
USE_QR_LOGIN = True

SMTP_CONFIG = {
    "host": "smtp.example.com",
    "port": 465,
    "use_ssl": True,
    "username": "watcher@example.com",
    "password": None,
    "from": "watcher@example.com",
    "to": "recipient@example.com",
}
```

- `PUBLIC_BASE_URL`：可选。填写公网 HTTPS 地址时使用网页二维码；留空时直接通过邮件发送五分钟有效的 NEU Pass 一次性认证链接。
- `BIND_PORT`：本机监听端口；程序只监听 `127.0.0.1`。
- `CHECK_INTERVAL_SECONDS`：成绩检查间隔，最小为 `300` 秒（五分钟）。
- `USE_WEBVPN = True`：校外服务器通过 WebVPN 访问教务系统。
- `USE_WEBVPN = False`：具有校内 IP 的服务器直连教务系统。
- `USE_QR_LOGIN = True`：会话失效时发送网页二维码登录链接。
- `USE_QR_LOGIN = False`：使用环境变量中的学号和密码自动登录及续登。

推荐组合：

| 服务器环境 | 推荐配置 | 说明 |
|---|---|---|
| 校外 | `USE_WEBVPN = True`、`USE_QR_LOGIN = True` | WebVPN 账密登录可能触发短信或设备验证，二维码更稳定 |
| 校内 | `USE_WEBVPN = False`、`USE_QR_LOGIN = False` | 直连模式通常可以使用账密自动续登 |

当 `SMTP_CONFIG["password"] = None` 时，需要环境变量：

```bash
export NEU_WATCHER_SMTP_PASSWORD='SMTP应用专用密码'
```

账密模式还需要：

```bash
export NEU_WATCHER_USERNAME='学号'
export NEU_WATCHER_PASSWORD='统一认证密码'
```

学号和密码不会写入 `data`。程序默认只在北京时间 `09:00–21:00` 查询成绩。

启动时可临时覆盖检查间隔；不传参数时使用代码中的 `CHECK_INTERVAL_SECONDS`：

```bash
python neu_grade_watcher.py --check-interval-seconds 300
```

## 2. 安装并后台运行

以下命令适用于 Ubuntu。进入脚本所在目录(自行创建)后创建虚拟环境并安装依赖：

```bash
cd /opt/grades
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install requests pycryptodome "qrcode[pil]"
```

设置所需环境变量后，可使用 `nohup` 后台运行：

```bash
nohup .venv/bin/python neu_grade_watcher.py > watcher.out 2>&1 &
echo $! > watcher.pid
```

也可以在启动时指定检查间隔：

```bash
nohup .venv/bin/python neu_grade_watcher.py \
  --check-interval-seconds 300 > watcher.out 2>&1 &
echo $! > watcher.pid
```

本机服务地址为：

```text
http://127.0.0.1:5559
http://127.0.0.1:5559/healthz
```

其中端口应与 `BIND_PORT` 一致。查看运行状态或停止服务：

```bash
cat watcher.out
curl -s http://127.0.0.1:5559/healthz
kill "$(cat watcher.pid)"
```

每次启动都会检查已保存会话。首次成功取得成绩后会发送完整成绩快照邮件，之后仅在成绩变化时发送更新邮件。

邮件采用加密持久化队列：SMTP 暂时不可用时不会丢失登录、成绩或异常通知，后续检查周期会自动重试。相同运行异常默认六小时内只通知一次；无法自动恢复的登录错误会先发送停止通知，再终止监控服务。

## 3. 邮件链接与反向代理

### 无公网地址或域名

保持 `PUBLIC_BASE_URL = ""`。会话失效后，程序会立即创建 NEU Pass 一次性认证链接并发送邮件：

- 链接只对应本轮认证，最长有效五分钟。
- 程序发送邮件后只轮询五分钟；确认成功后继续本轮成绩查询。
- 超时未确认会放弃本轮查询并销毁链接。
- 程序等到下一次既定检查周期后，重新发送一封包含新链接的邮件。
- 邮件会提示链接有效期；旧邮件中的链接超时后不能再次使用。
- 一次性认证邮件不会进入持久化重试队列，避免 SMTP 恢复后发送已经失效的链接。

这种方式不需要公网 IP、域名或反向代理，本机 HTTP 服务也无需向公网开放。

### 使用公网登录页面

配置 `PUBLIC_BASE_URL` 后，邮件中提供的链接格式为：

```text
https://grades.example.com/login/<随机登录令牌>
```

打开该链接后，`https://grades.example.com` 页面会显示东北大学统一认证二维码。链接只有在成功建立并保存教务会话后才失效。由于本脚本需要使用HTTPS访问，因此PUBLIC_BASE_URL应使用配置过SSL证书的公网地址/域名

- 仅生成并发送邮件链接时不会访问统一认证，也不会启动轮询。
- 用户打开邮件链接时才生成二维码并开始服务端轮询。
- 每次二维码流程最多运行五分钟；超时后自动停止轮询，刷新页面或点击“重新生成二维码”即可创建新流程。
- 五分钟超时不会使网页登录链接失效；只有成功建立并加密保存教务会话后，网页登录链接才失效。
- 账密被拒绝或触发短信/设备验证时，程序自动切换为二维码登录并发送邮件。
- 直连二维码仍无法访问时，当前进程自动切换到 WebVPN 并要求刷新；WebVPN 仍失败时发送错误邮件并停止服务。

程序只监听本机地址，例如：

```text
http://127.0.0.1:5559
```

因此 `PUBLIC_BASE_URL` 必须通过 OpenResty、Nginx 或其他 HTTPS 网关反向代理到本机服务，不能直接把 `127.0.0.1` 地址发送给用户。以 OpenResty/Nginx 为例，在域名对应的 HTTPS `server` 中加入：

```nginx
location / {
    proxy_pass http://127.0.0.1:5559;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

反向代理配置中的端口同样必须与 `BIND_PORT` 一致。无需将该端口直接开放到公网。

运行数据保存在 `data/`，其中 `auth_session.enc` 和 `email_outbox.enc` 均为加密文件。该目录、虚拟环境、缓存和 `nohup` 输出已由 `.gitignore` 排除，不应提交到 Git。
