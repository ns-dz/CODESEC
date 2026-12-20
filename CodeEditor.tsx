import { defaultKeymap, history, historyKeymap } from '@codemirror/commands';
import { cpp } from '@codemirror/lang-cpp';
import { javascript } from '@codemirror/lang-javascript';
import { python } from '@codemirror/lang-python';
import {
  bracketMatching,
  defaultHighlightStyle,
  syntaxHighlighting,
} from '@codemirror/language';
import { Compartment, EditorState, RangeSetBuilder } from '@codemirror/state';
import { oneDark } from '@codemirror/theme-one-dark';
import {
  Decoration,
  EditorView,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  type DecorationSet,
  ViewPlugin,
  type ViewUpdate,
} from '@codemirror/view';
import { useEffect, useRef } from 'react';
import type { SupportedLanguage } from '../engine/types';

interface CodeEditorProps {
  value: string;
  onChange: (next: string) => void;
  language: SupportedLanguage | null;
  darkMode: boolean;
  highlightLine?: number | null;
  minHeight?: string;
  placeholder?: string;
}

const langCompartment = new Compartment();
const themeCompartment = new Compartment();
const highlightCompartment = new Compartment();

function getLanguageExtension(lang: SupportedLanguage | null) {
  switch (lang) {
    case 'python':
      return python();
    case 'c':
    case 'cpp':
      return cpp();
    case 'javascript':
    default:
      return javascript();
  }
}

function makeLineHighlightExtension(targetLine?: number | null) {
  if (!targetLine || targetLine < 1) return [];
  const mark = Decoration.line({ class: 'codsec-highlight-line' });
  return ViewPlugin.fromClass(
    class {
      decorations: DecorationSet;
      constructor(view: EditorView) {
        this.decorations = this.build(view);
      }
      update(update: ViewUpdate) {
        if (update.docChanged) this.decorations = this.build(update.view);
      }
      build(view: EditorView) {
        const builder = new RangeSetBuilder<Decoration>();
        if (targetLine <= view.state.doc.lines) {
          const line = view.state.doc.line(targetLine);
          builder.add(line.from, line.from, mark);
        }
        return builder.finish();
      }
    },
    { decorations: (v) => v.decorations }
  );
}

export function CodeEditor({
  value,
  onChange,
  language,
  darkMode,
  highlightLine,
  minHeight = '440px',
  placeholder,
}: CodeEditorProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  useEffect(() => {
    if (!containerRef.current) return;

    const state = EditorState.create({
      doc: value,
      extensions: [
        lineNumbers(),
        highlightActiveLineGutter(),
        highlightActiveLine(),
        history(),
        bracketMatching(),
        keymap.of([...defaultKeymap, ...historyKeymap]),
        langCompartment.of(getLanguageExtension(language)),
        themeCompartment.of(
          darkMode ? oneDark : syntaxHighlighting(defaultHighlightStyle, { fallback: true })
        ),
        highlightCompartment.of(makeLineHighlightExtension(highlightLine)),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
        EditorView.theme({
          '&': { minHeight, maxHeight: '620px' },
          '.cm-scroller': { overflow: 'auto', minHeight },
        }),
        EditorView.contentAttributes.of({
          'aria-label': 'محرر الكود البرمجي (LTR)',
          spellcheck: 'false',
        }),
      ],
    });

    const view = new EditorView({ state, parent: containerRef.current });
    viewRef.current = view;

    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // Mount once; incremental updates handled via effects below
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Sync external document updates (preset loads / uploaded files)
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== value) {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
    }
  }, [value]);

  // Update language syntax highlighting
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: langCompartment.reconfigure(getLanguageExtension(language)),
    });
  }, [language]);

  // Update theme
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: themeCompartment.reconfigure(
        darkMode ? oneDark : syntaxHighlighting(defaultHighlightStyle, { fallback: true })
      ),
    });
  }, [darkMode]);

  // Highlight & scroll to offending line
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: highlightCompartment.reconfigure(
        makeLineHighlightExtension(highlightLine)
      ),
    });
    if (highlightLine && highlightLine >= 1 && highlightLine <= view.state.doc.lines) {
      const lineObj = view.state.doc.line(highlightLine);
      view.dispatch({
        effects: EditorView.scrollIntoView(lineObj.from, { y: 'center' }),
      });
    }
  }, [highlightLine]);

  return (
    <div className="relative rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#1e2430] overflow-hidden">
      <div ref={containerRef} dir="ltr" />
      {!value && placeholder && (
        <div
          className="pointer-events-none absolute top-4 right-5 left-12 text-right text-sm text-slate-400 dark:text-slate-500 select-none"
          aria-hidden="true"
        >
          {placeholder}
        </div>
      )}
    </div>
  );
}
