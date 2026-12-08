import React, { useState } from 'react';
import { CodeBlock } from '../../components/common/CodeBlock';
import { Modal } from '../../components/common/Modal';
import type { GoRouteExtensions } from '../../types';
import { Check, Copy } from 'lucide-react';
import type { ChatMessage, CodeExportLanguage } from './types';

const escapeShellSingle = (val: string): string => `'${val.replace(/'/g, `'\\''`)}'`;

interface CodeExportModalProps {
  isOpen: boolean;
  onClose: () => void;
  virtualKey: string;
  activeModel: string;
  systemPrompt: string;
  messages: ChatMessage[];
  temperature: number;
  maxTokens: number;
  streamMode: boolean;
  seed?: number;
  extensions?: GoRouteExtensions;
  cacheHeaders: Record<string, string>;
  copiedSnippet: boolean;
  onCopy: (text: string) => void;
}

export const CodeExportModal: React.FC<CodeExportModalProps> = ({
  isOpen,
  onClose,
  virtualKey,
  activeModel,
  systemPrompt,
  messages,
  temperature,
  maxTokens,
  streamMode,
  seed,
  extensions,
  cacheHeaders,
  copiedSnippet,
  onCopy,
}) => {
  const [exportLanguage, setExportLanguage] = useState<CodeExportLanguage>('curl');
  const [includeKeyInExport, setIncludeKeyInExport] = useState(false);

  if (!isOpen) return null;

  const getCodeSnippet = (lang: CodeExportLanguage) => {
    const key = includeKeyInExport && virtualKey.trim() ? virtualKey.trim() : '$GOROUTE_API_KEY';
    const endpoint = `${window.location.origin}/v1/chat/completions`;
    const baseUrl = `${window.location.origin}/v1`;
    const msgs = [
      ...(systemPrompt ? [{ role: 'system', content: systemPrompt }] : []),
      ...messages.map((m) => ({ role: m.role, content: m.content })),
    ];
    if (msgs.length === 0) {
      msgs.push({ role: 'user', content: 'Hello GoRoute Gateway!' });
    }

    const reqBody = {
      model: activeModel,
      messages: msgs,
      temperature,
      max_tokens: maxTokens,
      stream: streamMode,
      ...(seed !== undefined ? { seed } : {}),
      ...(extensions ? { goroute_extensions: extensions } : {}),
    };

    switch (lang) {
      case 'curl': {
        const extraHdrLines = Object.entries(cacheHeaders)
          .map(([k, v]) => `  -H ${escapeShellSingle(`${k}: ${v}`)} \\\n`)
          .join('');
        return `curl -X POST ${escapeShellSingle(endpoint)} \\
  -H ${escapeShellSingle(`Authorization: Bearer ${key}`)} \\
  -H 'Content-Type: application/json' \\
${extraHdrLines}  -d ${escapeShellSingle(JSON.stringify(reqBody, null, 2))}`;
      }

      case 'python': {
        const hdrArg =
          Object.keys(cacheHeaders).length > 0
            ? `, extra_headers=${JSON.stringify(cacheHeaders)}`
            : '';
        const seedArg = seed !== undefined ? `, seed=${seed}` : '';
        if (!streamMode) {
          return `from openai import OpenAI
client = OpenAI(api_key=${JSON.stringify(key)}, base_url=${JSON.stringify(baseUrl)})
resp = client.chat.completions.create(model=${JSON.stringify(activeModel)}, messages=${JSON.stringify(msgs)}, temperature=${temperature}, max_tokens=${maxTokens}, stream=False${seedArg}${hdrArg})
print(resp.choices[0].message.content)`;
        }
        return `from openai import OpenAI
client = OpenAI(api_key=${JSON.stringify(key)}, base_url=${JSON.stringify(baseUrl)})
for c in client.chat.completions.create(model=${JSON.stringify(activeModel)}, messages=${JSON.stringify(msgs)}, temperature=${temperature}, max_tokens=${maxTokens}, stream=True${seedArg}${hdrArg}):
    print(c.choices[0].delta.content or "", end="", flush=True)`;
      }

      case 'ts': {
        const seedProp = seed !== undefined ? `, seed: ${seed}` : '';
        const optsArg =
          Object.keys(cacheHeaders).length > 0
            ? `, { headers: ${JSON.stringify(cacheHeaders)} }`
            : '';
        if (!streamMode) {
          return `import OpenAI from 'openai';
const client = new OpenAI({ apiKey: ${JSON.stringify(key)}, baseURL: ${JSON.stringify(baseUrl)} });
const resp = await client.chat.completions.create({ model: ${JSON.stringify(activeModel)}, messages: ${JSON.stringify(msgs)}, temperature: ${temperature}, max_tokens: ${maxTokens}, stream: false${seedProp} }${optsArg});
console.log(resp.choices[0]?.message?.content || '');`;
        }
        return `import OpenAI from 'openai';
const client = new OpenAI({ apiKey: ${JSON.stringify(key)}, baseURL: ${JSON.stringify(baseUrl)} });
const stream = await client.chat.completions.create({ model: ${JSON.stringify(activeModel)}, messages: ${JSON.stringify(msgs)}, temperature: ${temperature}, max_tokens: ${maxTokens}, stream: true${seedProp} }${optsArg});
for await (const c of stream) process.stdout.write(c.choices[0]?.delta?.content || '');`;
      }

      case 'go': {
        const goHdrs = Object.entries(cacheHeaders)
          .map(([k, v]) => `  req.Header.Set(${JSON.stringify(k)}, ${JSON.stringify(v)})\n`)
          .join('');
        return `package main
import ("bytes"; "encoding/json"; "io"; "net/http"; "os")
func main() {
  body, _ := json.Marshal(map[string]any{"model": ${JSON.stringify(activeModel)}, "messages": ${JSON.stringify(msgs)}, "temperature": ${temperature}, "stream": ${streamMode}${seed !== undefined ? `, "seed": ${seed}` : ''}})
  req, _ := http.NewRequest("POST", ${JSON.stringify(endpoint)}, bytes.NewBuffer(body))
  req.Header.Set("Authorization", "Bearer "+${JSON.stringify(key)})
  req.Header.Set("Content-Type", "application/json")
${goHdrs}  resp, err := http.DefaultClient.Do(req); if err != nil { panic(err) }
  defer resp.Body.Close(); io.Copy(os.Stdout, resp.Body)
}`;
      }
    }
  };

  return (
    <Modal
      title="Export Inference Request Code"
      isOpen={isOpen}
      onClose={() => {
        onClose();
        setIncludeKeyInExport(false);
      }}
      size="lg"
    >
      <div className="space-y-4">
        <div className="flex items-center justify-between border-b border-border-subtle pb-2">
          <div className="flex gap-2">
            {(['curl', 'python', 'ts', 'go'] as const).map((lang) => (
              <button
                key={lang}
                onClick={() => setExportLanguage(lang)}
                className={`px-3 py-1 rounded text-xs font-mono uppercase transition ${
                  exportLanguage === lang
                    ? 'bg-accent-primary text-accent-contrast font-bold'
                    : 'bg-surface-elevated text-brand-muted hover:text-brand-title'
                }`}
              >
                {lang}
              </button>
            ))}
          </div>

          <button
            onClick={() => onCopy(getCodeSnippet(exportLanguage))}
            className="flex items-center gap-1.5 px-3 py-1 bg-surface-elevated hover:bg-surface-hover border border-border-subtle text-brand-body hover:text-brand-title rounded text-xs font-mono transition"
          >
            {copiedSnippet ? (
              <Check className="w-3.5 h-3.5 text-status-success" />
            ) : (
              <Copy className="w-3.5 h-3.5" />
            )}
            {copiedSnippet ? 'Copied' : 'Copy'}
          </button>
        </div>

        <label htmlFor="playground-export-include-key" className="flex items-center gap-2 text-xs font-mono text-brand-muted select-none cursor-pointer">
          <input
            id="playground-export-include-key"
            name="includeKeyInExport"
            type="checkbox"
            checked={includeKeyInExport}
            disabled={!virtualKey.trim()}
            onChange={(e) => setIncludeKeyInExport(e.target.checked)}
            className="rounded border-border-subtle bg-surface-input text-accent-primary focus:ring-accent-primary disabled:opacity-40"
          />
          <span className={!virtualKey.trim() ? 'opacity-50' : ''}>
            Embed current session virtual key instead of{' '}
            <code className="text-brand-body">$GOROUTE_API_KEY</code>
          </span>
        </label>

        <CodeBlock code={getCodeSnippet(exportLanguage)} language={exportLanguage} />
      </div>
    </Modal>
  );
};
