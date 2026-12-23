import React from "react";

export default function CyberShieldLogo({ size = 28, className = "" }: { size?: number; className?: string }) {
  return (
    <img 
      src="/apple-touch-icon.png" 
      alt="CyberShield" 
      className={`shrink-0 object-contain drop-shadow-[0_0_10px_rgba(0,180,255,0.4)] ${className}`}
      style={{ width: size, height: size }}
    />
  );
}
