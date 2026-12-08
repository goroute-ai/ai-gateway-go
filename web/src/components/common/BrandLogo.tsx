import React from 'react';

interface BrandLogoProps {
  className?: string;
  decorative?: boolean;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({
  className = 'w-7 h-7',
  decorative = false,
}) => (
  <svg
    viewBox="0 0 32 32"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden={decorative || undefined}
    role={decorative ? undefined : 'img'}
    aria-label={decorative ? undefined : 'GoRoute AI Gateway'}
  >
    <rect
      x="2"
      y="2"
      width="28"
      height="28"
      rx="7"
      className="fill-accent-soft stroke-accent-primary"
      strokeWidth="1.75"
    />
    <path
      d="M9 21.5L15 10.5L19 17.5L23 11.5"
      className="stroke-accent-primary"
      strokeWidth="2.4"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <circle cx="23" cy="11.5" r="2.2" className="fill-accent-primary" />
  </svg>
);
