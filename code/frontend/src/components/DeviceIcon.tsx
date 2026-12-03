import { Bluetooth, Camera, HardDrive, Keyboard, Network, Usb } from "lucide-react";
import type { DeviceIconKind } from "../utils/format";

interface DeviceIconProps {
  kind: DeviceIconKind;
  size?: number;
}

export function DeviceIcon({ kind, size = 15 }: DeviceIconProps) {
  switch (kind) {
    case "hard-drive":
      return <HardDrive size={size} aria-hidden="true" />;
    case "camera":
      return <Camera size={size} aria-hidden="true" />;
    case "bluetooth":
      return <Bluetooth size={size} aria-hidden="true" />;
    case "keyboard":
      return <Keyboard size={size} aria-hidden="true" />;
    case "network":
      return <Network size={size} aria-hidden="true" />;
    default:
      return <Usb size={size} aria-hidden="true" />;
  }
}
