export const GiB = 1024 ** 3;

export function rootDiskDefaults(offeringRootDiskBytes: number | undefined, minTemplateGiB: number) {
  const minimumBytes = minTemplateGiB * GiB;
  const defaultBytes = Math.max(offeringRootDiskBytes ?? minimumBytes, minimumBytes);
  return { defaultBytes, inputGiB: Math.ceil(defaultBytes / GiB) };
}

export function effectiveRootDisk(defaultBytes: number, customized: boolean, inputGiB: number, valid: boolean) {
  return customized && valid ? inputGiB * GiB : defaultBytes;
}

export function isCustomRootDisk(effectiveBytes: number, offeringRootDiskBytes: number | undefined) {
  return offeringRootDiskBytes !== undefined && effectiveBytes !== offeringRootDiskBytes;
}
