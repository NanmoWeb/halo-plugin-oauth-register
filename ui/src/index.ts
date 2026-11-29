import { definePlugin } from "@halo-dev/ui-shared";
import type { UserProfileTab } from "@halo-dev/ui-shared";
import { markRaw } from "vue";
import MenuIcon from "./components/MenuIcon";
import BindingsView from "./views/BindingsView.vue";
import OAuthBindingTab from "./views/OAuthBindingTab.vue";
import "./style.css";

export default definePlugin({
  components: {},
  routes: [
    {
      parentName: "ToolsRoot",
      route: {
        path: "oauth-register",
        name: "OAuthRegister",
        component: BindingsView,
        meta: {
          title: "OAuth 注册对照表",
          searchable: true,
          menu: {
            name: "OAuth 注册对照表",
            group: "tool",
            icon: markRaw(MenuIcon),
            priority: 91,
          },
        },
      },
    },
  ],
  ucRoutes: [],
  extensionPoints: {
    // 在用户中心「个人资料」页新增「账号站绑定」页签（与官方 auth-passkey 插件的做法一致）
    "uc:user:profile:tabs:create": (): UserProfileTab[] => [
      {
        id: "oauth-register:binding",
        label: "账号站绑定",
        component: markRaw(OAuthBindingTab),
        priority: 30,
      },
    ],
  },
});
