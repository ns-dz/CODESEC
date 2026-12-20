import { analyzeProject } from './analyzer';
import type { FileInput } from './types';

interface WorkerRequest {
  type: 'scan';
  files: FileInput[];
  reportName: string;
}

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const data = event.data;
  if (!data || data.type !== 'scan') return;

  try {
    const report = analyzeProject(data.files, data.reportName, (progress) => {
      self.postMessage({ type: 'progress', progress });
    });
    self.postMessage({ type: 'done', report });
  } catch (err) {
    const message =
      err instanceof Error ? err.message : 'حدث خطأ غير متوقع أثناء التحليل.';
    self.postMessage({ type: 'error', message });
  }
};
