import { cn } from '../lib/utils';

interface BrandLogoProps {
  className?: string;
  size?: number;
}

export function BrandLogo({ className, size }: BrandLogoProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      width={size}
      height={size}
      aria-hidden="true"
      className={cn('shrink-0 text-zinc-900 dark:text-zinc-100', className)}
    >
      <path d="M13 10H20L32 25L26.4 32L20 24V54H13A5 5 0 0 1 8 49V15A5 5 0 0 1 13 10Z" fill="currentColor" />
      <path d="M20 40L44 10V24L20 54Z" fill="var(--accent-primary, #10B981)" />
      <path d="M44 10H51A5 5 0 0 1 56 15V49A5 5 0 0 1 51 54H44V10Z" fill="currentColor" />
    </svg>
  );
}
