# Локальные ресурсы RustyClear

- **Golos Text.** Оригинальный файл GolosText[wght].ttf с переменным весом из
  [Google Fonts](https://github.com/google/fonts/tree/c1eda9233c33ad7775b27efd794f931095cf6133/ofl/golostext)
  скопирован без изменений из ранее проверенной локальной копии. SHA-256: 17bb58fb69aec2dfb047a2ebf52534023e9b688c97a6b7ac795b0a72912c2063.
  Лицензия [SIL OFL 1.1](fonts/OFL.txt).
- **Phosphor Icons.** Оригинальные SVG Regular из [@phosphor-icons/core 2.1.1](https://www.npmjs.com/package/@phosphor-icons/core/v/2.1.1).
  [Официальный архив](https://registry.npmjs.org/@phosphor-icons/core/-/core-2.1.1.tgz)
  проверен по npm integrity: sha512-v4ARvrip4qBCImOE5rmPUylOEK4iiED9ZyKjcvzuezqMaiRASCHKcRIuvvxL/twvLpkfnEODCOJp5dM4eZilxQ==.
  Для карантина взят archive.svg: в выбранной версии нет archive-box.svg.
  Лицензия [MIT](icons/LICENSE).
- Ресурсы встраиваются в бинарник при сборке. Приложение не загружает шрифты или
  иконки из сети и не меняет системные шрифты.
