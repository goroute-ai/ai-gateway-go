import { describe, expect, it } from 'vitest';
import ts from 'typescript';

const tsxSources = import.meta.glob<string>('../**/*.tsx', {
  query: '?raw',
  import: 'default',
  eager: true,
});

function nonTestSources(): Array<[string, string]> {
  return Object.entries(tsxSources)
    .filter(([rel]) => !rel.endsWith('.test.tsx'))
    .sort(([a], [b]) => a.localeCompare(b));
}

const CONTROL_TAGS = new Set(['input', 'select', 'textarea']);

function getJsxAttrNames(attrs: ts.JsxAttributes): Map<string, ts.JsxAttribute> {
  const map = new Map<string, ts.JsxAttribute>();
  for (const prop of attrs.properties) {
    if (ts.isJsxAttribute(prop) && ts.isIdentifier(prop.name)) {
      map.set(prop.name.text, prop);
    }
  }
  return map;
}

function getStringAttr(attr?: ts.JsxAttribute): string | null {
  if (!attr?.initializer) return null;
  if (ts.isStringLiteral(attr.initializer)) return attr.initializer.text;
  if (ts.isJsxExpression(attr.initializer) && attr.initializer.expression) {
    const expr = attr.initializer.expression;
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
      return expr.text;
    }
  }
  return null;
}

describe('Operator Web UI form accessibility hygiene (TypeScript AST)', () => {
  it('ensures every <input>, <select>, and <textarea> declares id, name, and an accessible label', () => {
    const entries = nonTestSources();
    expect(entries.length).toBeGreaterThan(0);

    const violations: string[] = [];

    for (const [rel, text] of entries) {
      const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
      const htmlForIds = new Set<string>();
      const dynamicHtmlFor = { present: false };

      const collectLabels = (node: ts.Node) => {
        if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
          const tagName = node.tagName.getText(sf);
          if (tagName === 'label') {
            const attrs = getJsxAttrNames(node.attributes);
            const htmlFor = attrs.get('htmlFor');
            if (htmlFor) {
              const staticVal = getStringAttr(htmlFor);
              if (staticVal) htmlForIds.add(staticVal);
              else dynamicHtmlFor.present = true;
            }
          }
        }
        ts.forEachChild(node, collectLabels);
      };
      collectLabels(sf);

      const walk = (node: ts.Node, insideLabelOrField: boolean) => {
        let nextInside = insideLabelOrField;
        if (ts.isJsxElement(node)) {
          const tagName = node.openingElement.tagName.getText(sf);
          if (tagName === 'label' || tagName === 'Field') {
            nextInside = true;
          }
        }

        if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
          const tag = node.tagName.getText(sf);
          if (CONTROL_TAGS.has(tag)) {
            const attrs = getJsxAttrNames(node.attributes);
            const hasId = attrs.has('id');
            const hasName = attrs.has('name');
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;

            if (!hasId || !hasName) {
              violations.push(
                `${rel}:${line} <${tag}> missing ${!hasId ? 'id' : ''}${!hasId && !hasName ? '+' : ''}${!hasName ? 'name' : ''}`
              );
            }

            const isHidden =
              getStringAttr(attrs.get('type')) === 'hidden' ||
              getStringAttr(attrs.get('aria-hidden')) === 'true';
            const idVal = getStringAttr(attrs.get('id'));
            const hasAriaLabel = attrs.has('aria-label') || attrs.has('aria-labelledby');
            const hasMatchingHtmlFor = (idVal !== null && htmlForIds.has(idVal)) || dynamicHtmlFor.present;

            if (!isHidden && !insideLabelOrField && !hasAriaLabel && !hasMatchingHtmlFor) {
              violations.push(
                `${rel}:${line} <${tag}> missing accessible label (aria-label, <label htmlFor>, or <Field>)`
              );
            }
          }
        }

        ts.forEachChild(node, (child) => walk(child, nextInside));
      };
      walk(sf, false);
    }

    expect(violations).toEqual([]);
  });

  it('ensures every password input lives in a form with an accessible username field', () => {
    const entries = nonTestSources();
    const violations: string[] = [];

    for (const [rel, text] of entries) {
      const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
      let hasPasswordInput = false;
      let hasForm = false;
      let hasUsernameField = false;

      const walk = (node: ts.Node) => {
        if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
          const tag = node.tagName.getText(sf);
          const attrs = getJsxAttrNames(node.attributes);
          if (tag === 'form' || tag === 'FormModal') hasForm = true;
          if (tag === 'input') {
            const typeAttr = attrs.get('type');
            if (typeAttr && /['"]password['"]/.test(typeAttr.getText(sf))) {
              hasPasswordInput = true;
            }
            if (getStringAttr(attrs.get('autoComplete')) === 'username') {
              hasUsernameField = true;
            }
          }
        }
        ts.forEachChild(node, walk);
      };
      walk(sf);

      if (hasPasswordInput && (!hasForm || !hasUsernameField)) {
        violations.push(
          `${rel}: password input requires <form>/<FormModal> (${hasForm}) and autoComplete="username" (${hasUsernameField})`
        );
      }
    }

    expect(violations).toEqual([]);
  });
});
