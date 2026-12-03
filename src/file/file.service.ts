import { Injectable, Logger } from '@nestjs/common';
import { Readable } from 'stream';
import * as fs from 'fs';
import * as path from 'path';
import { CloudProvidersMetaData } from './cloud.providers.metadata';
import { R_OK } from 'constants';

@Injectable()
export class FileService {
  private readonly logger = new Logger(FileService.name);
  private cloudProviders = new CloudProvidersMetaData();

  // Allowlist of valid file paths for CWE-73 remediation
  private readonly ALLOWED_FILES = [
    'config/products/crystals/amber.jpg',
    'config/products/crystals/amethyst.jpg',
    'config/products/crystals/axinite.jpg',
    'config/products/crystals/bismuth.jpg',
    'config/products/crystals/emerald.jpg',
    'config/products/crystals/labradorite.jpg',
    'config/products/crystals/opal.jpg',
    'config/products/crystals/pietersite.jpg',
    'config/products/crystals/pyrite.jpg',
    'config/products/crystals/ruby.jpg',
    'config/products/crystals/sapphire.jpg',
    'config/products/crystals/shattuckite.jpg'
  ];

  private validateFilePath(file: string): string {
    const safeIndex = this.ALLOWED_FILES.indexOf(file);
    if (safeIndex === -1) {
      throw new Error('Operation not permitted');
    }
    return this.ALLOWED_FILES.at(safeIndex);
  }

  async getFile(file: string): Promise<Readable> {
    this.logger.log(`Reading file: ${JSON.stringify(file)}`);

    if (file.startsWith('/')) {
      throw new Error('Operation not permitted');
    } else if (file.startsWith('http')) {
      const content = await this.cloudProviders.get(file);

      if (content) {
        return Readable.from(content);
      } else {
        throw new Error(`no such file or directory, access '${file}'`);
      }
    } else {
      const safePath = this.validateFilePath(file);
      const resolvedPath = path.resolve(process.cwd(), safePath);

      await fs.promises.access(resolvedPath, R_OK);

      return fs.createReadStream(resolvedPath);
    }
  }

  async deleteFile(file: string): Promise<boolean> {
    if (file.startsWith('/')) {
      throw new Error('cannot delete file from this location');
    } else if (file.startsWith('http')) {
      throw new Error('cannot delete file from this location');
    } else {
      const safePath = this.validateFilePath(file);
      const resolvedPath = path.resolve(process.cwd(), safePath);
      await fs.promises.unlink(resolvedPath);
      return true;
    }
  }
}
