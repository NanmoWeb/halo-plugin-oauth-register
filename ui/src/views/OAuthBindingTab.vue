<script lang="ts" setup>
import { onMounted, ref } from "vue";
import { VButton, VCard, VLoading, VTag, Toast } from "@halo-dev/components";

interface BindingStatus {
  bound: boolean;
  haloUsername?: string;
  oauthUsername?: string;
  realName?: string;
  boundAt?: string;
  error?: string;
}

const STATUS_API = "/apis/oauth-register.api.halo.run/v1alpha1/binding/me";

const loading = ref(true);
const status = ref<BindingStatus>({ bound: false });

async function loadStatus() {
  loading.value = true;
  try {
    const response = await fetch(STATUS_API, {
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store",
    });
    if (response.status === 401) {
      status.value = { bound: false, error: "未登录" };
      return;
    }
    status.value = (await response.json()) as BindingStatus;
  } catch {
    status.value = { bound: false, error: "查询绑定状态失败" };
  } finally {
    loading.value = false;
  }
}

/** 绑定：整页跳转到插件提供的 OAuth 入口（服务端以会话判定当前用户） */
function startBind() {
  window.location.href = "/oauth-bind";
}

/** 解绑：同样是整页跳转，服务端只解除当前会话用户的绑定 */
function unbind() {
  if (!window.confirm("确定解除当前账号与账号站账号的绑定吗？解除后将无法用该账号站账号登录本站。")) {
    return;
  }
  window.location.href = "/oauth-unbind";
}

onMounted(async () => {
  // 绑定/解绑回调会带这些参数回到用户中心
  const params = new URLSearchParams(window.location.search);
  const result = params.get("bind");

  await loadStatus();

  // 刚绑定的记录可能还没进索引/缓存未失效，这里补拉一次，避免「提示绑定成功但状态还是未绑定」
  if (result === "success" && !status.value.bound) {
    await new Promise((resolve) => setTimeout(resolve, 1000));
    await loadStatus();
  }

  if (result === "success") {
    Toast.success("绑定成功");
  } else if (result === "unbound") {
    Toast.success("已解除绑定");
  } else if (result === "bound") {
    Toast.warning("当前账号已绑定账号站账号");
  } else if (result === "error") {
    Toast.error(params.get("msg") || "操作失败，请稍后重试");
  }
});
</script>

<template>
  <VCard title="账号站绑定">
    <VLoading v-if="loading" />

    <template v-else>
      <div v-if="status.bound" class="binding">
        <div class="binding__row">
          <span class="binding__label">绑定状态</span>
          <VTag theme="success">已绑定</VTag>
        </div>
        <div class="binding__row">
          <span class="binding__label">账号站账号</span>
          <span class="binding__value">{{ status.oauthUsername }}</span>
        </div>
        <div v-if="status.realName" class="binding__row">
          <span class="binding__label">姓名</span>
          <span class="binding__value">{{ status.realName }}</span>
        </div>
        <div v-if="status.boundAt" class="binding__row">
          <span class="binding__label">绑定时间</span>
          <span class="binding__value">{{ status.boundAt }}</span>
        </div>
        <p class="binding__hint">
          当前账号（{{ status.haloUsername }}）已绑定上述账号站账号，可使用「用 NM Account 登录」直接进入本账号。
          如需更换，请先解除绑定。
        </p>
        <div class="binding__actions">
          <VButton type="danger" @click="unbind">解除绑定</VButton>
        </div>
      </div>

      <div v-else class="binding">
        <div class="binding__row">
          <span class="binding__label">绑定状态</span>
          <VTag>未绑定</VTag>
        </div>
        <p class="binding__hint">
          绑定后可使用「用 NM Account 登录」直接进入本账号，无需再记住博客密码。
          点击「立即绑定」会跳转到账号站完成登录与授权，授权结果只会绑定到<b>当前登录的博客账号</b>。
        </p>
        <p v-if="status.error" class="binding__error">{{ status.error }}</p>
        <div class="binding__actions">
          <VButton type="primary" @click="startBind">立即绑定</VButton>
        </div>
      </div>
    </template>
  </VCard>
</template>

<style scoped>
.binding {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.binding__row {
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: 14px;
}

.binding__label {
  width: 96px;
  color: #6b7280;
  flex: 0 0 auto;
}

.binding__value {
  color: #111827;
  font-weight: 500;
}

.binding__hint {
  margin: 4px 0 0;
  font-size: 13px;
  line-height: 1.8;
  color: #6b7280;
}

.binding__error {
  margin: 0;
  font-size: 13px;
  color: #dc2626;
}

.binding__actions {
  margin-top: 8px;
}
</style>
