//! Форматы ресурсов окна, системного лотка и пакетов для трёх платформ.

use iced::window::icon;

fn assert_orbit(rgba: &[u8], width: u32, opaque: bool) {
    let pixels = rgba.as_chunks::<4>().0;
    let w = width as usize;
    let pixel = |x, y| pixels[(w * y / 16) * w + w * x / 16];
    let [red, green, blue, alpha] = pixel(5, 4);
    assert!(red > green && green > blue && alpha == 255, "диск {w}px");
    let [red, _, blue, alpha] = pixel(12, 10);
    assert!(blue > red && alpha == 255, "дуга {w}px");
    // Даже при 16 px между диском и дугой остаётся просвет по обеим осям.
    for gap in [pixel(8, 4), pixel(5, 7)] {
        if opaque {
            assert!(gap[..3].iter().all(|&channel| channel > 230));
        } else {
            assert!(gap[3] < 32, "просвет {w}px");
        }
    }
}

#[test]
fn windows_has_small_dpi_steps_and_a_large_window_icon() {
    let ico = include_bytes!("../../../assets/icon.ico");
    let count = usize::from(u16::from_le_bytes([ico[4], ico[5]]));
    let entries = ico[6..6 + 16 * count].as_chunks::<16>().0;
    for side in [16, 20, 24, 32, 40, 48, 64, 80, 96, 128, 256] {
        // В каталоге ICO нуль кодирует сторону 256 px.
        let entry = entries
            .iter()
            .find(|e| e[..2] == [side as u8; 2])
            .expect("кадр ICO");
        let length = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        let (rgba, size) = icon::from_file_data(&ico[offset..offset + length], None)
            .expect("PNG в ICO")
            .into_raw();
        assert_eq!((size.width, size.height), (side, side));
        assert_orbit(&rgba, side, false);
    }
    let (rgba, size) = icon::from_file_data(ico, None).expect("ICO").into_raw();
    assert_eq!((size.width, size.height), (256, 256));
    assert_eq!(rgba[3], 0);
}

#[test]
fn macos_masks_its_own_corners_and_linux_preserves_alpha() {
    let mac = include_bytes!("../../../assets/icon-macos.png");
    let linux = include_bytes!("../../../assets/icon.png");
    let (rgba, size) = icon::from_file_data(mac, None).expect("macOS").into_raw();
    assert_eq!((size.width, size.height), (1024, 1024));
    assert!(rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 255));
    assert_orbit(&rgba, size.width, true);

    let (rgba, size) = icon::from_file_data(linux, None).expect("Linux").into_raw();
    assert_eq!(size.width, size.height);
    assert!(size.width >= 512);
    assert_eq!(rgba[3], 0);
    assert_eq!(rgba[rgba.len() - 1], 0);
    let center = (size.width as usize / 2) * (size.width as usize + 1);
    assert_eq!(rgba[4 * center + 3], 255);
    assert_orbit(&rgba, size.width, false);
}

#[test]
fn tray_template_preserves_the_disc_and_crescent() {
    let png = include_bytes!("../../../assets/tray.png");
    let (rgba, size) = icon::from_file_data(png, None).expect("tray").into_raw();
    assert_eq!((size.width, size.height), (64, 64));
    assert!(rgba.as_chunks::<4>().0.iter().all(|p| p[..3] == [0, 0, 0]));
    let alpha = |x: usize, y: usize| rgba[(y * 64 + x) * 4 + 3];
    for (x, y) in [(20, 16), (48, 36), (32, 54)] {
        assert_eq!(alpha(x, y), 255, "знак ({x}, {y})");
    }
    for (x, y) in [(0, 0), (32, 16), (20, 28), (10, 58), (63, 63)] {
        assert_eq!(alpha(x, y), 0, "просвет ({x}, {y})");
    }
}

#[test]
fn linux_tray_keeps_the_same_silhouette_with_a_contrasting_edge() {
    let png = include_bytes!("../../../assets/tray-linux.png");
    let (rgba, size) = icon::from_file_data(png, None)
        .expect("Linux tray")
        .into_raw();
    let (mask, _) = icon::from_file_data(include_bytes!("../../../assets/tray.png"), None)
        .unwrap()
        .into_raw();
    assert_eq!((size.width, size.height), (64, 64));
    let mut edge = false;
    for (pixel, template) in rgba.as_chunks::<4>().0.iter().zip(mask.as_chunks::<4>().0) {
        if template[3] == 255 {
            assert_eq!(pixel, &[0, 0, 0, 255]);
        } else if template[3] == 0 && pixel[3] > 128 {
            edge = true;
            assert!(pixel[0] > 220);
        }
    }
    assert!(edge);
}
