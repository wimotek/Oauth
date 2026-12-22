import React from 'react';
import { Cpu } from 'lucide-react';
import type { Locale } from '../types';
import { TRANSLATIONS } from '../lib/i18n';
import { AdminApiTokensSection } from './AdminApiTokensSection';

interface McpApiViewProps {
  locale: Locale;
  sessionToken: string;
  issuerUrl?: string;
}

const MCP_TOOLS = [
  { name: 'list_applications', descZh: '列出所有已注册的 OIDC 业务应用', descEn: 'List registered OIDC applications' },
  { name: 'get_login_theme', descZh: '读取指定应用的托管登录页主题配置', descEn: 'Read hosted login theme for an app' },
  { name: 'update_login_theme', descZh: '更新托管登录页品牌、布局与配色', descEn: 'Update hosted login branding and styles' },
  { name: 'list_connectors', descZh: '查询已配置的社会化登录连接器状态', descEn: 'List configured social connectors' },
  { name: 'get_auth_policy', descZh: '获取全局认证方式与安全策略', descEn: 'Read global authentication policy' },
  { name: 'list_users', descZh: '查询集成网站终端用户目录摘要', descEn: 'List end-user directory entries' },
];

export function McpApiView({ locale, sessionToken, issuerUrl }: McpApiViewProps) {
  const t = TRANSLATIONS[locale];
  const isZh = locale === 'zh-CN' || locale === 'zh-TW';

  return (
    <div className="space-y-8">
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          {t.mcpApiTitle}
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 i18n-safe">
          {t.mcpApiSubtitle}
        </p>
      </div>

      {/* Token minting + mcp.json endpoint card */}
      <AdminApiTokensSection
        locale={locale}
        sessionToken={sessionToken}
        issuerUrl={issuerUrl}
      />

      {/* Available MCP Tools Catalog */}
      <section className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              {isZh ? '内置 MCP 工具目录 (Streamable HTTP)' : 'Built-in MCP Tools Catalog (Streamable HTTP)'}
            </h2>
          </div>
          <span className="text-xs font-mono text-slate-500">
            {isZh ? `${MCP_TOOLS.length} 个可用工具` : `${MCP_TOOLS.length} tools`}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {MCP_TOOLS.map((tool) => (
            <div
              key={tool.name}
              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0D1321] p-3.5 space-y-1"
            >
              <code className="text-xs font-mono font-semibold text-indigo-600 dark:text-indigo-400">
                {tool.name}
              </code>
              <p className="text-[11px] text-slate-600 dark:text-slate-400">
                {isZh ? tool.descZh : tool.descEn}
              </p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
