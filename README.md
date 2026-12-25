# Halo 注册门禁插件（OAuth 强制验证）

为 [Halo 2.x](https://halo.run) 博客的**注册入口**加一道门禁：用户必须先到
**NM Account 账号站**完成 OAuth 授权，才被允许提交注册表单；插件同时维护
「账号站账户 ↔ Halo 用户」对照表，并保证**一个账号站账户只能注册一个博客账号**。

- 身份提供方：<https://user.nmkangaroo.top>（OAuth 2.0 授权码模式）
- 账号站仓库：<https://github.com/NanmoWeb/nm-account>
- 适配 Halo：`2.22+`（开发与验证基于 2.27）

---

## 功能

| 能力 | 说明 |
|---|---|
| 注册门禁 | 访问注册页（默认 `/signup`）且无有效票据时，强制 302 到账号站授权 |
| 回调换票 | 回调处校验唯一性 → 用 `code` 换令牌 → 取用户信息 → 签发 10 分钟票据 Cookie |
| 唯一性校验 | 已绑定过的账号站账户**在回调处**即被拦截并跳转提示页，不进入表单 |
| 用户中心绑定 | `/uc/profile` 新增「账号站绑定」页签（前端扩展点 `uc:user:profile:tabs:create`）：未绑定显示「立即绑定」，已绑定显示账号与时间并提供「解除绑定」 |
| 账号站登录 | 访问 `/oauth-login` → 账号站授权 → 按**账号站用户名**查对照表，命中即建立 Halo 会话直接登录；未命中提示「尚未注册」 |
| 账号对照表 | 记录 Halo 用户名、账号站用户名（主键）、账号站用户 ID、真实姓名（仅展示）、绑定时间 |
| 控制台管理页 | 「工具 → OAuth 注册对照表」：查看绑定关系、手动绑定历史账号 |
| 动态回调 | 按请求的 `scheme://X-Forwarded-Host` 生成 `redirect_uri`，兼容多入口访问 |

---

## 工作原理

```
浏览器 ──GET /signup──> 门禁过滤器
                          │ 无票据
                          ├── 302 → 账号站 /oauth/authorize（带 state=/signup）
   账号站登录+授权 ────────> 303 → /apis/oauth-register.api.halo.run/v1alpha1/callback?code=…
                          │
                          ├─ 查对照表：该账号站账户已绑定？──是──> 303 /oauth-blocked?error=…
                          │ 否
                          ├─ POST /oauth/token 换 access_token
                          ├─ GET  /oauth/userinfo 取 {id, username, real_name}
                          ├─ 签发票据（Cookie oauth_register_ticket，10 分钟）
                          └─ 303 → /signup
浏览器 ──GET /signup（带票据）──> 放行渲染注册表单
浏览器 ──POST /signup──────────> 对比注册前后最新 Halo 用户，出现新用户即视为成功，
                                写入对照表并作废票据

浏览器 ──GET /oauth-login────> 302 账号站 /oauth/authorize（state 标记 login|落地路径）
                          │
                          ├─ 查对照表：spec.oauthUsername = 账号站用户名
                          │   命中 → 写 SecurityContext 进 Halo 会话 → 303 落地页（登录完成）
                          │   未命中 → 303 /oauth-login-result「尚未注册」提示页
```

对照关系以**账号站用户名**为主键（姓名会重名，数字 ID 早期手动绑定拿不到）；
登录与注册的唯一性校验都按用户名匹配，数字 ID 仅作历史数据兜底。

两个有意为之的实现细节：

1. **提交阶段完全不读请求体**。Halo 上游插件（验证码等）会消费请求体，一旦包装/读取就会
   导致表单字段为空、CSRF 校验失败。因此注册是否成功改为「注册前后 Halo 用户列表是否新增」判定，
   不依赖响应码（验证码插件可能把响应改写成 500）。
2. **拒绝分支必须显式分支**。Reactor 里若写成 `.flatMap(拒绝).switchIfEmpty(放行)`，
   拒绝返回的 `Mono<Void>` 是空的，会被 `switchIfEmpty` 当成「没有命中」而继续放行。
   本插件改用 `Optional` 显式区分命中/未命中。

---


## OAuth 服务端接入（支持任意标准 OAuth 2.0 / OIDC 服务端）

插件默认对接 NM Account，也可以在「后台 → 插件 → OAuth 注册门禁 → 设置」里改成任意标准服务端（Keycloak、Authentik、Logto、通用 OIDC 提供方等）：

| 配置项 | 说明 |
|---|---|
| OAuth 服务端地址 `authServerUrl` | Issuer / Base URL，例如 `https://keycloak.example.com/realms/myrealm` |
| 授权/令牌/用户信息端点 `authorizeUrl` / `tokenUrl` / `userinfoUrl` | 留空时用 `{服务端地址}/oauth/{authorize,token,userinfo}`；可填完整 URL 或相对路径 |
| OIDC 自动发现 `autoDiscovery` | 开启后，未显式填写的端点从 `{服务端地址}/.well-known/openid-configuration` 自动获取（缓存 10 分钟） |
| 授权范围 `scope` | 默认 `read`（NM Account 用）；标准 OIDC 常填 `openid profile` 或 `openid profile email` |
| 令牌认证方式 `tokenAuthMethod` | `client_secret_post`（默认）或 `client_secret_basic`（HTTP Basic，部分服务端强制要求） |
| 字段映射 `userIdField` / `usernameField` / `realNameField` | 逗号分隔按顺序回退，支持 `a.b` 点路径；默认 `id,sub`、`username,preferred_username,login,email`、`real_name,name,nickname`。`userId` 兼容字符串 `sub` |

注意：如果切到非 NM Account 的服务端，`scope` 未包含 `openid` 或对方 userinfo 只有 `sub` 时，请确认字段链里包含 `sub` / `preferred_username`（默认值已兼容）。

## 用户中心绑定接口

| 路径 | 说明 |
|---|---|
| `GET /apis/oauth-register.api.halo.run/v1alpha1/binding/me` | 当前登录用户的绑定状态（服务端会话判定，未登录 401/302） |
| `GET /oauth-bind` | 发起绑定：301/302 跳转账号站授权，state 里只放**一次性 token** |
| `GET /oauth-unbind` | 解除**当前用户**的绑定（同时删 OAuthBinding 与 UserConnection） |
| `GET /oauth-bind/complete?token=...` | OAuth 回调后的落库：token 由服务端签发，校验会话用户与 token 里的目标用户一致后才写入 |

鉴权要点：接口不接受任何 userId/username 参数；OAuth 回调用一次性 token 反查「发起绑定时登录的那个用户」，
再与当前会话比对，不一致直接拒绝；已绑定时页面不渲染绑定入口，接口层也会拒绝重复绑定。

> 版本要求：UC 页签依赖 Halo 2.26+ 的 ESM UI 插件机制（`ui/ui-plugin.json`），因此 plugin.yaml 的
> `requires` 提到 `>=2.26.0`；打包时必须把打包器产出的 `main.<hash>.js` + `assets/` + `ui-plugin.json`
> 原样放进 jar 的 `ui/` 目录，否则 Halo 会把插件判成 `legacy`，用户中心根本不会加载它。

> 实现提醒：这些接口写成 RouterFunction 端点而不是 AdditionalWebFilter —— 插件的 WebFilter
> 跑在 Halo 安全链之外，`ReactiveSecurityContextHolder` 是空的；端点内才能拿到当前用户
> （与官方 auth-passkey 插件一致）。另外必须排除 `AnonymousAuthenticationToken`，
> 否则匿名请求会被当成 `anonymousUser`。

## 安装

1. 构建（需要 JDK 21）：

   ```bash
   ./gradlew build -x test
   # 产物：build/libs/halo-plugin-oauth-register-<version>.jar
   ```

2. 在 Halo 控制台「插件 → 安装」，上传该 jar；或直接放入
   `~/.halo2/plugins/` 后重启 Halo。

3. 启用插件，进入「设置 → OAuth 注册门禁」填写：

   | 配置项 | 说明 |
   |---|---|
   | 启用门禁 | 关闭时插件不拦截任何请求 |
   | 账号站地址 | 如 `https://user.nmkangaroo.top` |
   | 客户端 ID / 密钥 | 账号站 `oauth_client` 登记的值 |
   | 回调地址 | 留空则按请求动态生成；填写则固定使用（需与账号站登记值一致） |
   | 注册页路径 | 默认 `/signup`，支持多个 |
   | 放行路径 | 额外不需要门禁的路径 |
   | 开放账号站登录 | 是否启用 `/oauth-login` 入口（默认开） |
   | 登录入口路径 | 默认 `/oauth-login`，把该地址放到主题登录页即可 |
   | 登录后落地路径 | 默认 `/uc`，没有用户中心插件时改成 `/` |

4. 在账号站登记回调地址，例如：

   ```sql
   UPDATE oauth_client
   SET redirect_uri = 'https://nmkangaroo.top/apis/oauth-register.api.halo.run/v1alpha1/callback,'
                    || 'https://c7.example.com:2907/apis/oauth-register.api.halo.run/v1alpha1/callback'
   WHERE client_id = 'halo';
   ```

> 回调地址、`client_id`、密钥三者任一不一致，都会在授权阶段得到
> 「无法识别这个应用」。排查方法见账号站仓库的 `docs/SSO.md`。

---

## 升级注意

插件静态资源（`/plugins/{name}/assets/**`）带 `max-age=31536000`，会被 Cloudflare 长期缓存。
Halo 以 `?v={plugin.version}` 作为缓存键，因此**改了控制台前端后必须提升 `plugin.yaml` 的
`spec.version`**，否则浏览器仍加载旧 bundle。

---

## 构建与目录

```
build.gradle              # Halo 插件 Gradle 插件 + 平台 BOM
src/main/java/run/halo/oauthregister/
  OAuthRegisterPlugin.java     # 插件入口、索引注册
  config/OAuthRegisterSettings.java
  filter/OAuthRegisterFilter.java   # 门禁 + 回调 + 提交拦截 + 提示页
  filter/BindingAdminFilter.java    # /oauth-bindings 管理页（独立页面）
  service/OAuthClientService.java    # authorize / token / userinfo 调用
  service/OAuthBindingService.java   # 对照表 CRUD 与唯一性校验
  service/OAuthTicketService.java    # 票据签发/校验/作废
  extension/OAuthBinding.java        # 自定义 Extension（存 extensions 表）
ui/                       # 控制台前端（Vue 3 + Vite）
```

CI：`.github/workflows/ci.yml`（JDK 21 + Gradle，构建含控制台 UI 的插件 jar）。
