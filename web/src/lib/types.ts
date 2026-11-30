export type ApiError = {
  status: number;
  message: string;
  requestId?: string;
  code?: string;
};

export type ApiResult<T> = { data?: T; error?: ApiError };

export type Operation = { id: string; status: string };

export type FileEntry = {
  path: string;
  size: number;
  digest: string | null;
  is_directory: boolean;
  classification: string;
};

export type FileRead = {
  path: string;
  content_type: string;
  content: number[];
};

export type FileDiff = {
  path: string;
  before_digest?: string;
  after_digest?: string;
  changed: boolean;
};
