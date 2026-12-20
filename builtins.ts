export const PYTHON_BUILTINS: readonly string[] = [
  'print', 'input', 'len', 'range', 'int', 'float', 'str', 'bool', 'list',
  'dict', 'set', 'tuple', 'open', 'type', 'isinstance', 'issubclass', 'id',
  'sum', 'min', 'max', 'abs', 'round', 'sorted', 'reversed', 'enumerate',
  'zip', 'map', 'filter', 'any', 'all', 'next', 'iter', 'super', 'dir',
  'vars', 'getattr', 'setattr', 'hasattr', 'delattr', 'callable', 'chr',
  'ord', 'hex', 'oct', 'bin', 'format', 'repr', 'hash', 'pow', 'divmod',
  'slice', 'object', 'property', 'classmethod', 'staticmethod', 'bytes',
  'bytearray', 'frozenset', 'complex', 'eval', 'exec', 'compile', 'help',
  'Exception', 'ValueError', 'TypeError', 'KeyError', 'IndexError',
  'NameError', 'AttributeError', 'RuntimeError', 'ZeroDivisionError',
  'FileNotFoundError', 'IOError', 'OSError', 'ImportError', 'True', 'False', 'None',
];

export const PYTHON_KEYWORDS: readonly string[] = [
  'False', 'None', 'True', 'and', 'as', 'assert', 'async', 'await', 'break',
  'class', 'continue', 'def', 'del', 'elif', 'else', 'except', 'finally',
  'for', 'from', 'global', 'if', 'import', 'in', 'is', 'lambda', 'nonlocal',
  'not', 'or', 'pass', 'raise', 'return', 'try', 'while', 'with', 'yield',
  'match', 'case',
];

export const JS_BUILTINS: readonly string[] = [
  'console', 'Math', 'JSON', 'Date', 'Array', 'Object', 'String', 'Number',
  'Boolean', 'Symbol', 'BigInt', 'Promise', 'Map', 'Set', 'WeakMap', 'WeakSet',
  'RegExp', 'Error', 'TypeError', 'ReferenceError', 'SyntaxError', 'RangeError',
  'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'decodeURI', 'encodeURI',
  'decodeURIComponent', 'encodeURIComponent', 'setTimeout', 'setInterval',
  'clearTimeout', 'clearInterval', 'fetch', 'alert', 'confirm', 'prompt',
  'document', 'window', 'navigator', 'location', 'history', 'localStorage',
  'sessionStorage', 'requestAnimationFrame', 'queueMicrotask', 'structuredClone',
  'URL', 'URLSearchParams', 'Headers', 'Request', 'Response', 'FormData',
  'Blob', 'File', 'FileReader', 'AbortController', 'TextEncoder', 'TextDecoder',
  'crypto', 'require', 'module', 'exports', 'process', 'Buffer', 'global',
  'globalThis', 'Infinity', 'NaN', 'undefined', 'eval', 'Function',
];

export const JS_KEYWORDS: readonly string[] = [
  'break', 'case', 'catch', 'class', 'const', 'continue', 'debugger', 'default',
  'delete', 'do', 'else', 'export', 'extends', 'false', 'finally', 'for',
  'function', 'if', 'import', 'in', 'instanceof', 'let', 'new', 'null',
  'return', 'super', 'switch', 'this', 'throw', 'true', 'try', 'typeof',
  'var', 'void', 'while', 'with', 'yield', 'async', 'await', 'of',
];

export const C_BUILTINS: readonly string[] = [
  'printf', 'fprintf', 'sprintf', 'snprintf', 'scanf', 'fscanf', 'sscanf',
  'puts', 'fputs', 'putchar', 'gets', 'fgets', 'getchar', 'fopen', 'fclose',
  'fread', 'fwrite', 'fseek', 'ftell', 'rewind', 'feof', 'ferror', 'fflush',
  'malloc', 'calloc', 'realloc', 'free', 'exit', 'abort', 'atexit', 'system',
  'popen', 'pclose', 'getenv', 'atoi', 'atol', 'atof', 'strtol', 'strtod',
  'strlen', 'strcpy', 'strncpy', 'strcat', 'strncat', 'strcmp', 'strncmp',
  'strchr', 'strstr', 'strtok', 'memcpy', 'memmove', 'memset', 'memcmp',
  'rand', 'srand', 'time', 'sizeof', 'NULL', 'stdin', 'stdout', 'stderr',
  'open', 'close', 'read', 'write', 'access', 'unlink', 'tmpnam', 'mktemp',
  'mkstemp', 'perror', 'strerror', 'errno', 'assert', 'isdigit', 'isalpha',
];

export const C_KEYWORDS: readonly string[] = [
  'auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do',
  'double', 'else', 'enum', 'extern', 'float', 'for', 'goto', 'if', 'inline',
  'int', 'long', 'register', 'restrict', 'return', 'short', 'signed', 'sizeof',
  'static', 'struct', 'switch', 'typedef', 'union', 'unsigned', 'void',
  'volatile', 'while', 'size_t', 'ssize_t', 'uint8_t', 'uint16_t', 'uint32_t',
  'uint64_t', 'int8_t', 'int16_t', 'int32_t', 'int64_t', 'bool', 'true', 'false',
];

export const CPP_BUILTINS: readonly string[] = [
  ...C_BUILTINS,
  'cout', 'cin', 'cerr', 'clog', 'endl', 'string', 'wstring', 'vector',
  'map', 'unordered_map', 'set', 'unordered_set', 'list', 'deque', 'queue',
  'stack', 'array', 'pair', 'tuple', 'optional', 'variant', 'any', 'span',
  'unique_ptr', 'shared_ptr', 'weak_ptr', 'make_unique', 'make_shared',
  'move', 'forward', 'swap', 'sort', 'find', 'copy', 'fill', 'transform',
  'begin', 'end', 'size', 'to_string', 'stoi', 'stol', 'stod', 'getline',
  'thread', 'mutex', 'lock_guard', 'unique_lock', 'scoped_lock', 'atomic',
  'ifstream', 'ofstream', 'fstream', 'stringstream', 'istringstream',
  'ostringstream', 'runtime_error', 'logic_error', 'invalid_argument',
  'out_of_range', 'exception', 'nullptr', 'std', 'dynamic_cast',
  'static_cast', 'const_cast', 'reinterpret_cast', 'async', 'future',
];

export const CPP_KEYWORDS: readonly string[] = [
  ...C_KEYWORDS,
  'alignas', 'alignof', 'and', 'and_eq', 'asm', 'bitand', 'bitor', 'catch',
  'class', 'compl', 'concept', 'consteval', 'constexpr', 'constinit',
  'decltype', 'delete', 'explicit', 'export', 'friend', 'mutable',
  'namespace', 'new', 'noexcept', 'not', 'not_eq', 'nullptr', 'operator',
  'or', 'or_eq', 'override', 'final', 'private', 'protected', 'public',
  'requires', 'template', 'this', 'throw', 'try', 'typeid', 'typename',
  'using', 'virtual', 'wchar_t', 'xor', 'xor_eq', 'auto', 'co_await', 'co_return',
];
