//! Форматы ресурсов окна, системного лотка и пакетов для трёх платформ.

use uikit::window::icon;

fn assert_penguin(rgba: &[u8], width: u32, mark: usize) {
    let pixels = rgba.as_chunks::<4>().0;
    let w = width as usize;
    let at = |v: usize| ((w - mark) * 128 + mark * v) / 256;
    let pixel = |x, y| pixels[at(y) * w + at(x)];
    assert_eq!(pixel(187, 52), [255; 4], "белый глаз вверху справа {w}px");
    for (x, y) in [(132, 74), (117, 161)] {
        let [red, _, blue, alpha] = pixel(x, y);
        assert!(
            blue > 155 && red < 100 && alpha == 255,
            "спина и ласта {w}px"
        );
    }
    assert_eq!(pixel(70, 42), pixels[0], "просвет над спиной {w}px");
    for (x, y) in [(151, 173), (170, 159)] {
        let [red, _, blue, alpha] = pixel(x, y);
        // На 16 px лапка занимает лишь часть пикселя.
        assert!(blue > 155 && red < 135 && alpha >= 192, "лапка {x} {w}px");
    }
    assert_eq!(pixel(218, 198), pixels[0], "просвет под клювом {w}px");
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
        assert_penguin(&rgba, side, side as usize);
    }
    let (rgba, size) = icon::from_file_data(ico, None).expect("ICO").into_raw();
    assert_eq!((size.width, size.height), (256, 256));
    assert_eq!(rgba[3], 0);
}

#[test]
fn macos_masks_its_own_corners_and_linux_preserves_alpha() {
    let frames: [(u32, &[u8]); 4] = [
        (16, include_bytes!("../../../assets/icon-macos-16.png")),
        (32, include_bytes!("../../../assets/icon-macos-32.png")),
        (64, include_bytes!("../../../assets/icon-macos-64.png")),
        (1024, include_bytes!("../../../assets/icon-macos.png")),
    ];
    for (side, png) in frames {
        let (rgba, size) = icon::from_file_data(png, None).expect("macOS").into_raw();
        assert_eq!((size.width, size.height), (side, side));
        assert!(rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 255));
        assert_penguin(&rgba, side, side as usize * 13 / 16);
    }

    let linux = include_bytes!("../../../assets/icon.png");
    let (rgba, size) = icon::from_file_data(linux, None).expect("Linux").into_raw();
    assert_eq!(size.width, size.height);
    assert!(size.width >= 512);
    assert_eq!(rgba[3], 0);
    assert_eq!(rgba[rgba.len() - 1], 0);
    let center = (size.width as usize / 2) * (size.width as usize + 1);
    assert_eq!(rgba[4 * center + 3], 255);
    assert_penguin(&rgba, size.width, size.width as usize);
}

#[test]
fn tray_template_preserves_the_belly_flipper_feet_and_eye() {
    let png = include_bytes!("../../../assets/tray.png");
    let (rgba, size) = icon::from_file_data(png, None).expect("tray").into_raw();
    assert_eq!((size.width, size.height), (64, 64));
    assert!(rgba.as_chunks::<4>().0.iter().all(|p| p[..3] == [0, 0, 0]));
    let alpha = |x: usize, y: usize| rgba[(y * 64 + x) * 4 + 3];
    for (x, y) in [(39, 15), (29, 41), (45, 29), (40, 35), (39, 42), (45, 38)] {
        assert_eq!(alpha(x, y), 255, "знак ({x}, {y})");
    }
    for (x, y) in [
        (0, 0),
        (19, 16),
        (46, 14),
        (39, 28),
        (43, 41),
        (55, 49),
        (63, 63),
    ] {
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
