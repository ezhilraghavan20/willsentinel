import { useEffect } from 'react';

// All images are Unsplash free licence — ethical hacking + network security themed
export const PAGE_IMAGES = {
  // Green matrix binary code — classic hacker aesthetic
  landing:   'https://images.unsplash.com/photo-1526374965328-7f61d4dc18c5?w=1920&q=85',
  // Dark terminal with code output — analyst workstation
  dashboard: 'https://images.unsplash.com/photo-1629654297299-c8506221ca97?w=1920&q=85',
  // Glowing network fiber optic data transmission
  flows:     'https://images.unsplash.com/photo-1558494949-ef010cbdcc31?w=1920&q=85',
  // PCB circuit board macro — hardware/device layer
  devices:   'https://images.unsplash.com/photo-1518770660439-4636190af475?w=1920&q=85',
  // Digital padlock / cyber threat visual
  security:  'https://images.unsplash.com/photo-1550751827-4bd374c3f58b?w=1920&q=85',
  // Dark server rack infrastructure — backend systems
  services:  'https://images.unsplash.com/photo-1544197150-b99a580bb7a8?w=1920&q=85',
  // Biometric fingerprint scanner — identity & access
  access:    'https://images.unsplash.com/photo-1614064641938-3bbee52942c7?w=1920&q=85',
};

export function usePageBackground(pageKey) {
  useEffect(() => {
    const url = PAGE_IMAGES[pageKey];
    if (!url) return;
    const prev = document.documentElement.style.getPropertyValue('--page-bg');
    document.documentElement.style.setProperty('--page-bg', `url('${url}')`);
    return () => document.documentElement.style.setProperty('--page-bg', prev || '');
  }, [pageKey]);
}
