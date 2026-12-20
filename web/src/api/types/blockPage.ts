export type BlockPageScene = 'default' | 'ban' | 'cc';

export interface BlockPageEntry {
  html: string;
}

export type BlockPagePages = Partial<Record<BlockPageScene, BlockPageEntry>>;

export interface BlockPageDocument {
  schema_version: 1;
  enabled: boolean;
  pages: BlockPagePages;
}

export interface BlockPageOverride {
  mode: 'inherit' | 'custom';
  pages?: BlockPagePages;
}

export interface BlockPageRecord {
  document: BlockPageDocument;
  etag: string | null;
}
