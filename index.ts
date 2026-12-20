import type { ParsedFileInfo, SupportedLanguage } from '../types';
import { parseCCpp } from './cCppParser';
import { parseJavaScript } from './jsParser';
import { parsePython } from './pythonParser';

export function parseSource(
  content: string,
  language: SupportedLanguage
): ParsedFileInfo {
  switch (language) {
    case 'python':
      return parsePython(content);
    case 'javascript':
      return parseJavaScript(content);
    case 'c':
      return parseCCpp(content, 'c');
    case 'cpp':
      return parseCCpp(content, 'cpp');
  }
}
